//! Spending (spec: "Transaction and spend circuit"): the coins a wallet is handed paying the outputs, change in
//! notes of standard sizes, notes of value 0 filling the shape, and the proof.

use crate::fees::{digits, shape};
use crate::savings::{pointer, saving};
use crate::{Owned, Payment, Posting, Public, Swap, secret};
use hash::{Digest, Tag, hash};
use keys::{Address, Seed};
use note::{Lock, MEMO, Note};
use spend::{Input, Witness};
use std::collections::{BTreeMap, BTreeSet};
use std::iter::{once, repeat};
use tree::DEPTH;
use tx::{TInput, Tx};
use zeroize::Zeroizing;

/// The note `value` moved to the newest pool by a transaction whose first nullifier is `nf`, back to `own`.
pub(crate) fn moved(value: u64, nf: &Digest, own: &Address, randomness: [u8; 32]) -> tx::Minted {
    let note = Note { value, rho: tx::moved_rho(nf, 0), memo: [0; MEMO], lock: None };
    let (output, inner, inner2) = note::seal(&note, own, randomness);
    tx::Minted { value, inner, inner2, output }
}

/// `bond` as `tx` posts it, its returns sealed to `own` at the value posted: what each is minted at the chain says.
/// Its owner's keys beside it sign it once the transaction is whole ([`funded`]).
pub(crate) fn posted(
    seed: &Seed,
    bond: Posting,
    tx: &Tx,
    own: &Address,
    randomness: [u8; 32],
) -> Option<(tx::Bond, keys::Spend)> {
    let Posting { claim, address, value } = bond;
    let owner = keys::transparent(seed, address);
    let sealed = |index| {
        let note = Note { value, rho: tx::Bond::rho(tx, index)?, memo: [0; MEMO], lock: None };
        let (output, inner, inner2) = note::seal(&note, own, randomness);
        Some(tx::Minted { value, inner, inner2, output })
    };
    Some((tx::Bond::post(claim, &owner, [sealed(0)?, sealed(1)?]), owner))
}

/// The proof's input `i` where a payment spends fewer notes than its shape: a note of value 0 of the wallet's address
/// `own`. It is not in the tree, so its `rho` and `r` are whatever the spender likes: drawn under `nk` from `first`, the
/// first thing the payment spends, and its place. Made again from the same, the payment shows the same nullifiers;
/// drawn anew, those that changed would be the notes of value 0, and the rest the count of real ones.
pub(crate) fn dummy(own: &Address, nk: &Digest, first: &Digest, i: u32) -> Input {
    let filler = |what: &[u8]| hash(Tag::Rho, &[what, nk, first, &i.to_le_bytes()]);
    Input {
        note: Note { value: 0, rho: filler(b"dummy rho"), memo: [0; note::MEMO], lock: None },
        owner: own.owner,
        r: Zeroizing::new(filler(b"dummy r")),
        position: 0,
        path: [[0; 64]; DEPTH],
        index: 0,
    }
}

/// The proof's input for one of the wallet's notes and its path.
pub(crate) fn input((coin, path): &(&Owned, [Digest; DEPTH])) -> Input {
    Input {
        note: coin.note.clone(),
        owner: coin.owner,
        r: coin.r.clone(),
        position: coin.position,
        path: *path,
        index: coin.address,
    }
}

/// An eighth of `money::PERIOD`, in blocks: the longest a reward waits to be re-noted, and what has to be left before
/// a pool's sealing for a note made in it after the next opened to move before it.
pub(crate) const LAST: u64 = money::PERIOD / 8;

/// `change` as notes of common values, d x 10^k with d from 1 to 9, one for each digit that is not 0, the largest
/// first, in the room a shape of `outs` outputs has beside `wanted` (spec: "The pool schedule"): the
/// last holds what the room leaves, and a payment in a shape of 2 keeps its change whole. A note moved later then
/// shows a value any wallet's change has, not the odd sum of one wallet's coins. A payment to no one, a move or a
/// re-noted reward, splits its change in a shape of 2 too: whole, one reward less the fee is the block's payout.
pub(crate) fn denominated(change: u64, outs: usize, wanted: usize) -> Vec<u64> {
    let room = if outs > 2 || wanted == 0 { outs - wanted } else { 1 };
    let (mut parts, mut place, mut left) = (Vec::new(), 1u64, change);
    while left > 0 {
        parts.push(left % 10 * place);
        (left, place) = (left / 10, place.saturating_mul(10));
    }
    parts.retain(|part| *part > 0);
    parts.reverse();
    let keep = room.max(1) - 1;
    if parts.len() > keep + 1 {
        let rest = parts[keep..].iter().sum();
        parts.truncate(keep);
        parts.push(rest);
    }
    parts
}

/// A shielded transaction, its proof still to make, and the witness that proof needs. The payment's notes, each
/// with its path under `anchor`, and its transparent coins pay each address its value and memo, the transparent
/// outputs and the fee; what is left comes back to the wallet's address 0. Notes of value 0 fill inputs and outputs
/// up to the smallest standard shape. A saved note among the coins is spent with its [`secret`]. Each transparent
/// coin's address makes its keys and signs, which is slow.
///
/// The notes are of one pool, and `anchor` is a root of it; with none, the pool is the newest at `height`. A
/// payment's notes stay in its pool, change included: a move would show the change's value beside the payment. A
/// payment to no one from a pool before the newest is the move of its notes there (spec: "The pool schedule").
///
/// `None` if the coins hold too little or are of two pools, no shape is large enough, more than one coin is locked
/// (a transaction reveals one secret), or the statement does not hold: a path that does not lead to the anchor, or
/// a locked coin that is not a saved note of this wallet.
#[must_use]
pub fn spend(seed: &Seed, pay: Payment, anchor: Digest, height: u64, randomness: [u8; 32]) -> Option<(Tx, Witness)> {
    let Payment { coins, public, to, t_to, fee, swap, save, bond } = pay;
    let locking = match swap {
        Some(Swap::Lock { hash, with, height }) if to.len() == 1 && save.is_none() => Some((hash, with, height)),
        Some(Swap::Lock { .. }) => return None,
        _ => None,
    };
    let beside = [save.map(|(_, value)| value), bond.as_ref().map(|bond| bond.value)].into_iter().flatten();
    let mut paid = to.iter().map(|(_, value, _)| *value).chain(t_to.iter().map(|out| out.value)).chain(beside);
    let paid = paid.try_fold(fee, u64::checked_add)?;
    let t_in = total(public)?;
    let change = coins.iter().try_fold(t_in, |sum, (coin, _)| sum.checked_add(coin.note.value))?.checked_sub(paid)?;
    let (newest, pool) = (money::pool_at(height), coins.first().map_or(money::pool_at(height), |(coin, _)| coin.pool));
    coins.iter().all(|(coin, _)| coin.pool == pool).then_some(())?;
    let wanted = to.len() + 2 * usize::from(save.is_some()) + usize::from(locking.is_some());
    // A payment to no one in the newest pool, a shielding, takes room for every digit (`spread`).
    let spread = wanted == 0 && t_to.is_empty() && bond.is_none() && pool == newest;
    let (ins, outs) = shape(coins.len(), if spread { digits(change).saturating_sub(1) } else { wanted })?;
    let addresses = keys::addresses(seed, once(0).chain(coins.iter().map(|(coin, _)| coin.address)));
    let own = &addresses[0];
    let random = |what: &[u8], i: u32| hash(Tag::Rho, &[what, &randomness, &i.to_le_bytes()]);
    let nk = keys::nk(seed);
    let first = coins.first().map_or_else(|| public.first().map(Public::mark), |(coin, _)| Some(coin.nullifier))?;
    let dummy = |i| dummy(own, &nk, &first, i);
    let inputs: Vec<Input> = coins.iter().map(input).chain((0..).map(dummy).skip(coins.len())).take(ins).collect();
    let nullifiers: Vec<Digest> = inputs.iter().map(|input| note::nullifier(&input.note, &nk, &input.r)).collect();
    // A locked coin paid to this wallet is its own saved note. One paid to another is spent as its backup, with
    // no secret.
    let locked = coins.iter().zip(&addresses[1..]);
    let mut locked = locked
        .filter(|((coin, _), address)| coin.note.lock.is_some() && coin.owner == address.owner)
        .map(|(coin, _)| coin);
    let reveal = match (locked.next(), locked.next()) {
        (None, _) => std::array::from_fn(|i| random(b"reveal", 0)[i]),
        (Some(_), None) if let Some(Swap::Claim(secret)) = swap => secret,
        (Some((coin, _)), None) => *secret(seed, &coin.note.rho),
        _ => return None,
    };
    let rho = |i| note::rho(&nullifiers[0], i);
    let moving = pool < newest && change > 0 && wanted == 0 && t_to.is_empty() && bond.is_none();
    let moves: Vec<_> = moving.then(|| moved(change, &nullifiers[0], own, randomness)).into_iter().collect();
    let change = if moves.is_empty() { change } else { 0 };
    // The pointer goes first and the saved note next to it: the backup wallet looks for it there.
    let saved = save.map(|(backup, value)| {
        let [saved, pointer] = saving(seed, 0, backup, value, &[rho(1), rho(0)], height, randomness);
        [(backup, pointer), (own, saved)]
    });
    let plain = |(address, value, memo)| (address, Note { value, rho: [0; 64], memo, lock: None });
    let pays = to.iter().map(|(address, value, memo)| (address, *value, *memo));
    // A swap's pointer back to this wallet goes first and its locked payment next to it, as a saving's do.
    let lock = |(hash, with, height)| Lock { hash, height, refund: own.owner, with };
    let pointer = locking.map(|locked| {
        // The very note locked, its memo too, so the pointer opens it.
        let (address, value, memo) = &to[0];
        let note = Note { value: *value, rho: rho(1), memo: *memo, lock: Some(lock(locked)) };
        (own, pointer(&note, &note::opening(&note, address, randomness), &address.owner))
    });
    let (outputs, made) = saved
        .into_iter()
        .flatten()
        .chain(pointer)
        .chain(
            pays.chain(denominated(change, outs, wanted).into_iter().map(|value| (own, value, [0; MEMO])))
                .chain(repeat((own, 0, [0; MEMO])))
                .map(plain),
        )
        .zip(0..)
        .take(outs)
        .map(|((address, mut note), i)| {
            if let Some(locked) = locking.filter(|_| i == 1) {
                note.lock = Some(lock(locked));
            }
            note.rho = rho(i);
            let value = note.value;
            let (output, inner, inner2) = note::seal(&note, address, randomness);
            (output, spend::Output { value, inner, inner2 })
        })
        .unzip();
    let tx = Tx {
        version: tx::VERSION,
        anchor,
        not_before: height,
        reveal,
        pool,
        nullifiers,
        outputs,
        moves,
        t_inputs: vec![],
        t_outputs: t_to,
        fee,
        proof: vec![],
        bond: None,
        carried: vec![],
        calls: vec![],
    };
    let bond = bond.and_then(|bond| posted(seed, bond, &tx, own, randomness));
    let tx = funded(seed, public, tx, bond, randomness);
    let keys = keys::spend(seed);
    let ((ml_dsa, slh_dsa), signature) = (keys::public(&keys), keys::sign(&keys, &tx.id(), randomness));
    let beside = [keys::enroll_cm(&keys), keys::moving(seed)[0]];
    let witness = Witness { ml_dsa, slh_dsa, beside, nk, signature, inputs, outputs: made };
    spend::holds(&tx, t_in, &witness).then_some((tx, witness))
}

/// `tx` with its proof, made from the `witness` [`spend()`] gave with it, where `t_in` is the total of the
/// transparent coins it shields: seconds of work on every thread. A witness that does not make `tx` a spend gives no
/// proof, and the transaction is then taken by no node.
#[must_use]
pub fn prove(mut tx: Tx, t_in: u64, witness: &Witness) -> Tx {
    tx.proof = proof::prove(&tx, t_in, witness).unwrap_or_default();
    tx
}

/// The total of transparent `coins`, if it fits.
#[must_use]
pub fn total(coins: &[Public]) -> Option<u64> {
    coins.iter().try_fold(0u64, |sum, coin| sum.checked_add(coin.value))
}

/// `tx` with the transparent `coins` as inputs and the `bond` it posts, each signed by its address's keys over the
/// transaction's ID.
pub(crate) fn funded(
    seed: &Seed,
    coins: &[Public],
    mut tx: Tx,
    bond: Option<(tx::Bond, keys::Spend)>,
    randomness: [u8; 32],
) -> Tx {
    let addresses: BTreeSet<u32> = coins.iter().map(|coin| coin.address).collect();
    let keys: BTreeMap<u32, keys::Spend> = addresses.into_iter().map(|i| (i, keys::transparent(seed, i))).collect();
    let input = |coin: &Public| TInput {
        tx: coin.tx,
        index: coin.index,
        key: *keys[&coin.address].ml_dsa.verification_key.as_ref(),
        other: keys::t_other(&keys[&coin.address]),
        signature: [0; keys::T_SIGNATURE],
        locked: None,
        fallback: None,
        multi: None,
    };
    tx.t_inputs = coins.iter().map(input).collect();
    if let Some((bond, owner)) = bond {
        tx.bond = Some(bond);
        tx.own(&owner, randomness);
    }
    let id = tx.id();
    // From `tx::BOTH_FROM` each key signs with its SLH-DSA key as well: seconds an address, its leave carried by the
    // first of its coins alone (`TInput::authorized_after`).
    let mut signed = BTreeSet::new();
    for (input, coin) in tx.t_inputs.iter_mut().zip(coins) {
        let keys = &keys[&coin.address];
        input.signature = keys::t_sign(keys, &id, randomness);
        if tx::both_at(tx.not_before) && signed.insert(coin.address) {
            input.fallback = Some(tx::Fallback::sign(keys, &id, randomness));
        }
    }
    tx
}
