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

/// The most public coins of one transaction in the open: a relay's largest packet ([`route::MOST`]) holds 142.
pub(crate) const TOGETHER: usize = 128;
/// The most beside a proof: that packet holds 45 beside the proof of 16 notes.
pub(crate) const PROVEN: usize = 40;

/// The public coins at the wallet's address `address` that are worth their place at `scale`, the largest first: all of
/// them, or the `most` largest. A coin takes most of a step, so one of less than a step is left: anyone may pay
/// an address many of them.
pub(crate) fn together(coins: &[Public], address: u32, scale: u64, most: usize) -> Vec<Public> {
    let mut coins = worth(coins, address, scale);
    coins.truncate(most);
    coins
}

/// Every public coin at `address` worth its place at `scale`, the largest first.
fn worth(coins: &[Public], address: u32, scale: u64) -> Vec<Public> {
    let worth = |coin: &&Public| coin.address == address && coin.value >= tx::STEP.saturating_mul(scale);
    let mut coins: Vec<Public> = coins.iter().filter(worth).cloned().collect();
    coins.sort_by_key(|coin| Reverse(coin.value));
    coins
}

/// The shieldings that move `amount` of the public coins `coins` in the block at height `block` at `scale`, or with no
/// amount every coin of `first` that one shielding takes ([`together`]): `first`'s coins, then those of the addresses
/// that hold most, each transaction of one address's coins, [`PROVEN`] at most, with its fee and the change it
/// leaves in the open. Coins that hold less than what is left go whole; the last leaves the rest as change. One
/// address a transaction keeps the others out of it, though shieldings that go out together show their addresses to
/// be one wallet's. `None` if the coins hold too little.
#[must_use]
pub fn shieldings(
    coins: &[Public],
    first: u32,
    amount: Option<u64>,
    block: u64,
    scale: u64,
) -> Option<Vec<(Vec<Public>, u64, u64)>> {
    let Some(mut left) = amount else {
        let one = together(coins, first, scale, PROVEN);
        let fee = spread(0, total(&one)?, tx::open_bytes(one.len(), 1, 0, block), scale)?;
        return (!one.is_empty()).then_some(vec![(one, fee, 0)]);
    };
    let mut others: Vec<u32> = addresses(coins).into_iter().filter(|address| *address != first).collect();
    others.sort_by_cached_key(|address| Reverse(total(&worth(coins, *address, scale))));
    let mut parts = vec![];
    for address in std::iter::once(first).chain(others) {
        for these in worth(coins, address, scale).chunks(PROVEN) {
            let (held, open) = (total(these)?, |outputs| tx::open_bytes(these.len(), 1, outputs, block));
            let fee = shield_fee(left, open(1), scale)?;
            if let Some(change) = held.checked_sub(left).and_then(|rest| rest.checked_sub(fee)) {
                parts.push((these.to_vec(), fee, change));
                return Some(parts);
            }
            // Short of the rest and a change: with none, what is over the rest's fee is fee too.
            let exact = shield_fee(left, open(0), scale)?;
            if held.checked_sub(left).is_some_and(|over| over >= exact) {
                parts.push((these.to_vec(), held - left, 0));
                return Some(parts);
            }
            let fee = spread(0, held, open(0), scale)?;
            let moved = held.checked_sub(fee).filter(|moved| *moved > 0)?;
            parts.push((these.to_vec(), fee, 0));
            // A whole shape's fee below the rest's: a few steps more than asked go.
            match left.checked_sub(moved) {
                Some(rest) if rest > 0 => left = rest,
                _ => return Some(parts),
            }
        }
    }
    None
}

/// The address whose public coins, [`together`] at `scale`, hold the most: the one a shielding takes when none is named.
/// `None` if no address holds any worth their place.
#[must_use]
pub fn fullest(coins: &[Public], scale: u64) -> Option<u32> {
    let held = addresses(coins).into_iter().map(|address| (total(&together(coins, address, scale, PROVEN)), address));
    held.filter(|(sum, _)| sum.is_some_and(|sum| sum > 0)).max_by_key(|(sum, _)| *sum).map(|(_, address)| address)
}

/// The addresses that hold `coins`.
fn addresses(coins: &[Public]) -> BTreeSet<u32> {
    coins.iter().map(|coin| coin.address).collect()
}

/// The public coins worth their place at `scale`, each address's [`TOGETHER`] largest, those of the address that holds
/// most first.
fn ranked(coins: &[Public], scale: u64) -> Vec<Public> {
    let addresses = addresses(coins).into_iter();
    let mut held: Vec<Vec<Public>> = addresses.map(|address| together(coins, address, scale, TOGETHER)).collect();
    held.sort_by_key(|these| Reverse(total(these)));
    held.concat()
}

/// The public bytes of a payment of `coins` to `outputs` outputs in the open in the block at height `block`. `None` if
/// they are more than one transaction takes: [`TOGETHER`] of one address, and fewer of several where each signs twice.
fn open(coins: &[Public], outputs: usize, block: u64) -> Option<usize> {
    let open = tx::open_bytes(coins.len(), addresses(coins).len(), outputs, block);
    (open <= tx::open_bytes(TOGETHER, 1, 2, block)).then_some(open)
}

/// The public coins that pay `amount` in the open in the block at height `block`, and the fee at `scale`: the fewest
/// of one address's coins [`together`], the largest first, from the address that pays with the fewest, or the coins
/// of those that hold most, the last as far as it needs, or, where those are too many, the largest of any. The rest of
/// an address's coins wait for the next payment, so an address holding several pays several times a block: a coin of a
/// payment not yet mined is spent by no other, and its change only once it is mined. What is left is change, for an
/// address never used ([`Ledger::next`](crate::Ledger::next)). `None` if they hold too little, or too little in the
/// coins one transaction takes.
#[must_use]
pub fn gather(coins: &[Public], amount: u64, block: u64, scale: u64) -> Option<(Vec<Public>, u64)> {
    let pays = |these: &[Public]| {
        let fee = fee_at(0, 0, open(these, 2, block)?, scale)?;
        (total(these)? >= amount.checked_add(fee)?).then_some((these.to_vec(), fee))
    };
    let fewest = |these: &[Public]| (1..=these.len().min(TOGETHER)).find_map(|n| pays(&these[..n]));
    let of = addresses(coins).into_iter().filter_map(|address| fewest(&together(coins, address, scale, TOGETHER)));
    of.min_by_key(|(these, _)| these.len()).or_else(|| {
        let mut ranked = ranked(coins, scale);
        fewest(&ranked).or_else(|| {
            ranked.sort_by_key(|coin| Reverse(coin.value));
            fewest(&ranked)
        })
    })
}

/// As many of `coins`, from the first, as one payment in the open takes with `outputs` outputs in the block at height
/// `block`.
fn front(mut coins: Vec<Public>, outputs: usize, block: u64) -> Vec<Public> {
    coins.truncate(TOGETHER);
    while open(&coins, outputs, block).is_none() {
        coins.pop();
    }
    coins
}

/// The most [`gather`] pays from `coins` in the block at height `block` at `scale`: what the largest of them that one
/// transaction takes hold, less its fee. What a person whose payment needs more of them is told.
#[must_use]
pub fn at_most(coins: &[Public], block: u64, scale: u64) -> u64 {
    let mut ranked = ranked(coins, scale);
    ranked.sort_by_key(|coin| Reverse(coin.value));
    let these = front(ranked, 2, block);
    let fee = open(&these, 2, block).and_then(|open| fee_at(0, 0, open, scale));
    total(&these).zip(fee).map_or(0, |(held, fee)| held.saturating_sub(fee))
}

/// The public payments that pay `amount` in the open in the block at height `block` at `scale`, each with its coins, its
/// fee and what it pays: the one [`gather`] gathers, if one holds it all. If not, as many coins as a transaction takes,
/// those of the address that holds most and then the next's, pay what they hold less their fee, and so on until
/// [`gather`] finds the rest, its change to an address never used. `None` if the coins hold too little.
#[must_use]
pub fn public_parts(coins: &[Public], amount: u64, block: u64, scale: u64) -> Option<Vec<(Vec<Public>, u64, u64)>> {
    let (mut left, mut owed, mut parts) = (coins.to_vec(), amount, vec![]);
    loop {
        if let Some((these, fee)) = gather(&left, owed, block, scale) {
            parts.push((these, fee, owed));
            return Some(parts);
        }
        let these = front(ranked(&left, scale), 1, block);
        let (held, fee) = (total(&these)?, fee_at(0, 0, open(&these, 1, block)?, scale)?);
        // Enough for the rest without a change's bytes: what is over is fee.
        if held.checked_sub(fee).is_some_and(|rest| rest >= owed) {
            parts.push((these, held - owed, owed));
            return Some(parts);
        }
        let paid = held.checked_sub(fee).filter(|paid| *paid > 0)?;
        owed = owed.checked_sub(paid)?;
        left.retain(|coin| !these.contains(coin));
        parts.push((these, fee, paid));
    }
}

/// How many digits of `value` are not 0: the notes of common values it is written as.
pub(crate) fn digits(value: u64) -> usize {
    std::iter::successors(Some(value), |left| Some(left / 10).filter(|left| *left > 0)).filter(|v| v % 10 > 0).count()
}

/// The fewest of `notes`, largest first, that hold `amount` for `pays` payments and the fee of the shape they
/// take, with `open` public bytes, at `scale` times the floor (`Ledger::scale`), and that fee. A locked note is left
/// out: a saved note is spent on purpose. `None` if they hold too little, or more notes than a transaction spends.
#[must_use]
pub fn choose<'a>(
    notes: impl IntoIterator<Item = &'a Coin>,
    pays: usize,
    amount: u64,
    open: usize,
    scale: u64,
) -> Option<(Vec<Spent<'a>>, u64)> {
    picked(&plain(notes), pays, amount, open, scale)
}

/// The transactions that pay `amount` to the same `pays` payments, with `open` public bytes each, at `scale`, each
/// with its notes, its fee and what it pays: the one [`choose`] chooses, if one holds it all. If not, the largest
/// notes of the newest pool, as many as a transaction spends, pay what they hold less their fee rounded down to two
/// figures, the rest change, and so on until [`choose`] finds the rest, so the balance goes whatever the size of its
/// notes. A part that paid what its notes hold would show their sum, and rewards' values are the chain's to see. They
/// go out together, each by its own relays, and the payee is paid a note by each. `None` if the notes hold too
/// little.
#[must_use]
pub fn parts<'a>(
    notes: impl IntoIterator<Item = &'a Coin>,
    pays: usize,
    amount: u64,
    open: usize,
    scale: u64,
) -> Option<Vec<(Vec<Spent<'a>>, u64, u64)>> {
    let (mut left, mut owed, mut parts) = (plain(notes), amount, vec![]);
    let most = tx::SHAPES[tx::SHAPES.len() - 1].0;
    loop {
        if let Some((coins, fee)) = picked(&left, pays, owed, open, scale) {
            parts.push((coins, fee, owed));
            return Some(parts);
        }
        let pool = left.first()?.0.pool;
        let these: Vec<Spent> =
            left.drain(..left.iter().take_while(|(coin, _)| coin.pool == pool).count().min(most)).collect();
        let fee = fee_at(these.len(), pays, open, scale)?;
        let held = these.iter().try_fold(0u64, |sum, (coin, _)| sum.checked_add(coin.note.value))?;
        let paid = round(held.checked_sub(fee)?);
        owed = owed.checked_sub(paid).filter(|_| paid > 0)?;
        parts.push((these, fee, paid));
    }
}

/// `value` with all but its two highest figures 0.
fn round(value: u64) -> u64 {
    let place = std::iter::successors(Some(1u64), |place| place.checked_mul(10)).find(|place| value / place < 100);
    place.map_or(value, |place| value / place * place)
}

/// The notes of `notes` a payment may spend, the newest pool's first and the largest first in each: a locked note is
/// spent on purpose.
fn plain<'a>(notes: impl IntoIterator<Item = &'a Coin>) -> Vec<Spent<'a>> {
    let plain = notes.into_iter().filter(|(coin, _)| coin.note.lock.is_none() && coin.note.value > 0);
    let mut plain: Vec<Spent> = plain.map(|(coin, path)| (coin, *path)).collect();
    plain.sort_by_key(|(coin, _)| (Reverse(coin.pool), Reverse(coin.note.value)));
    plain
}

/// [`choose`] from notes already [`plain`].
fn picked<'a>(plain: &[Spent<'a>], pays: usize, amount: u64, open: usize, scale: u64) -> Option<(Vec<Spent<'a>>, u64)> {
    // One pool's notes in a transaction, the newest pool's first, then the pool before's: a payment from that pool
    // keeps all its notes there, change included, so nothing of it shows; they move later alone, as any note there
    // does.
    let mut pools: Vec<u32> = plain.iter().map(|(coin, _)| coin.pool).collect();
    pools.dedup();
    pools.into_iter().find_map(|pool| {
        let these: Vec<Spent> = plain.iter().filter(|(coin, _)| coin.pool == pool).copied().collect();
        // No shape spends more notes than the largest.
        (0..=these.len().min(tx::SHAPES[tx::SHAPES.len() - 1].0)).find_map(|count| {
            let (fee, coins) = (fee_at(count, pays, open, scale)?, &these[..count]);
            let held = coins.iter().try_fold(0u64, |sum, (coin, _)| sum.checked_add(coin.note.value))?;
            (held >= amount.checked_add(fee)?).then(|| (coins.to_vec(), fee))
        })
    })
}
