//! Spending (spec: "Transaction and spend circuit"): the coins a wallet is handed paying the outputs, change in
//! notes of standard sizes, notes that hold nothing filling the shape, and the proof.

use crate::fees::{digits, shape, spreads};
use crate::savings::{pointer, saving};
use crate::{Owned, Passing, Payment, Posting, Public, Spent, Swap, escrow, sale, secret, trade};
use hash::{Digest, Tag, hash};
use keys::{Address, Seed};
use note::{Lock, LockHash, MEMO, Note, Output, Terms, Thing};
use spend::{Input, Witness};
use std::collections::{BTreeMap, BTreeSet};
use std::iter::{once, repeat};
use tree::DEPTH;
use tx::{Asset, TInput, Tx};
use zeroize::Zeroizing;

/// The note `value` moved to the newest pool by a transaction whose first nullifier is `nf`, back to `own`.
pub(crate) fn moved(value: u64, nf: &Digest, own: &Address, randomness: [u8; 32]) -> tx::Minted {
    let note = Note { value, thing: Thing::NONE, rho: tx::moved_rho(nf, 0), memo: [0; MEMO], lock: None };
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
        let note = Note { value, thing: Thing::NONE, rho: tx::Bond::rho(tx, index)?, memo: [0; MEMO], lock: None };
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
        note: Note { value: 0, thing: Thing::NONE, rho: filler(b"dummy rho"), memo: [0; note::MEMO], lock: None },
        owner: own.owner,
        r: Zeroizing::new(filler(b"dummy r")),
        cm2: [0; 64],
        position: 0,
        path: [[0; 64]; DEPTH],
        index: 0,
    }
}

/// What `coins` hold beside their value, together: `None` if two things are among them, for a payment has one.
fn held(coins: &[Spent<'_>]) -> Option<Thing> {
    let mut held = coins.iter().map(|(coin, _)| &coin.note.thing).filter(|thing| thing.amount > 0);
    let Some(first) = held.next() else { return Some(Thing::NONE) };
    let sum = |sum: u64, thing: &Thing| sum.checked_add(thing.amount).filter(|_| thing.asset == first.asset);
    Some(Thing { amount: held.try_fold(first.amount, sum)?, asset: first.asset })
}

/// What a transaction says it carries in the open: [`Tx::carried`].
type Carried = Vec<(u16, Asset)>;

/// What the first address paid is given of `held`, what stays with the wallet, and what the transaction says it
/// carries, as `passing` has it, for `wanted` notes to others and `open` transparent outputs: `None` if there is not
/// that much of it.
fn passed(held: Thing, passing: Option<&Passing>, (wanted, open): (usize, usize)) -> Option<(Thing, Thing, Carried)> {
    let part = |amount| if amount > 0 { Thing { amount, asset: held.asset } } else { Thing::NONE };
    let less = |amount| Some(part(held.amount.checked_sub(amount)?));
    Some(match passing {
        None => (Thing::NONE, held, vec![]),
        Some(Passing::Paid(amount)) if wanted == 1 && *amount > 0 => (part(*amount), less(*amount)?, vec![]),
        Some(Passing::Entering(asset)) if held.amount == 0 || held.asset == asset.id() => {
            let amount = held.amount.checked_add(asset.amount())?;
            (Thing::NONE, Thing { amount, asset: asset.id() }, vec![(u16::try_from(open).ok()?, asset.clone())])
        }
        Some(Passing::Leaving(asset)) if held.asset == asset.id() => {
            (Thing::NONE, less(asset.amount())?, vec![(0, asset.clone())])
        }
        _ => return None,
    })
}

/// The proof's input for one of the wallet's notes and its path.
pub(crate) fn input((coin, path): &(&Owned, [Digest; DEPTH])) -> Input {
    Input {
        note: coin.note.clone(),
        owner: coin.owner,
        r: coin.r.clone(),
        cm2: coin.cm2,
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
/// up to the smallest standard shape. A saved note among the coins is spent with its [`secret`]. What the notes hold
/// beside their value stays with the wallet, in its first note of the change: a locked note paid to it may hold
/// something its payer put there unasked. Of what `passing` names, only the rest stays. Each transparent coin's
/// address makes its keys and signs, which is slow.
///
/// The notes are of one pool, and `anchor` is a root of it; with none, the pool is the newest at `height`. A
/// payment's notes stay in its pool, change included: a move would show the change's value beside the payment. A
/// payment to no one from a pool before the newest is the move of its notes there (spec: "The pool schedule").
///
/// `None` if the coins hold too little, hold two things or are of two pools, no shape is large enough, more than one
/// coin needs a secret (a transaction reveals one), a lock has payments other than its own (one, or two for an
/// escrow, or none for a purchase) or a saving beside it, or the statement does not hold: a path that does not lead to
/// the anchor, or a locked coin that is not a saved note of this wallet, nor one it put up for sale or pays for.
#[must_use]
pub fn spend(seed: &Seed, pay: Payment, anchor: Digest, height: u64, randomness: [u8; 32]) -> Option<(Tx, Witness)> {
    let Payment { coins, public, to, t_to, fee, swap, save, bond, passing } = pay;
    let escrowed = matches!(swap, Some(Swap::Escrow { .. }));
    let locks = escrowed || matches!(swap, Some(Swap::Lock { .. } | Swap::Trade { .. }));
    let sells = matches!(swap, Some(Swap::Sale { .. }));
    let buys = if let Some(Swap::Buy { price, place }) = swap { Some((price, place)) } else { None };
    let alone = locks || sells || buys.is_some();
    if alone && (to.len() != usize::from(locks || sells) + usize::from(escrowed) || save.is_some()) {
        return None;
    }
    let beside = [save.map(|(_, value)| value), bond.as_ref().map(|bond| bond.value), buys.map(|(price, _)| price)];
    let beside = beside.into_iter().flatten();
    let mut paid = to.iter().map(|(_, value, _)| *value).chain(t_to.iter().map(|out| out.value)).chain(beside);
    let paid = paid.try_fold(fee, u64::checked_add)?;
    let t_in = total(public)?;
    let held = held(coins)?;
    let change = coins.iter().try_fold(t_in, |sum, (coin, _)| sum.checked_add(coin.note.value))?.checked_sub(paid)?;
    let (newest, pool) = (money::pool_at(height), coins.first().map_or(money::pool_at(height), |(coin, _)| coin.pool));
    coins.iter().all(|(coin, _)| coin.pool == pool).then_some(())?;
    let wanted = to.len() + 2 * usize::from(save.is_some()) + usize::from(locks) + usize::from(buys.is_some());
    let (paying, thing, carried) = passed(held, passing.as_ref(), (wanted, t_to.len()))?;
    // A payment to no one in the newest pool, a shielding, takes room for every digit (`spread`).
    let spread = spreads(wanted, !t_to.is_empty() || bond.is_some(), pool, newest);
    let (ins, outs) = shape(coins.len(), if spread { digits(change).saturating_sub(1) } else { wanted })?;
    let addresses = keys::addresses(seed, once(0).chain(coins.iter().map(|(coin, _)| coin.address)));
    let own = &addresses[0];
    let random = |what: &[u8], i: u32| hash(Tag::Rho, &[what, &randomness, &i.to_le_bytes()]);
    let nk = keys::nk(seed);
    let first = coins.first().map_or_else(|| public.first().map(Public::mark), |(coin, _)| Some(coin.nullifier))?;
    let dummy = |i| dummy(own, &nk, &first, i);
    let inputs: Vec<Input> = coins.iter().map(input).chain((0..).map(dummy).skip(coins.len())).take(ins).collect();
    let nullifiers: Vec<Digest> = inputs.iter().map(|input| note::nullifier(&input.note, &nk, &input.r)).collect();
    let reveal = revealed(seed, coins, &addresses[1..], swap, std::array::from_fn(|i| random(b"reveal", 0)[i]))?;
    let rho = |i| note::rho(&nullifiers[0], i);
    // The locked note is the second output, after the pointer.
    let (locking, shared) = lock_of(seed, swap, &rho(1));
    let selling = selling(seed, swap, &rho(0), own);
    let moving = pool < newest && change > 0 && wanted == 0 && t_to.is_empty() && bond.is_none();
    let moves: Vec<_> = moving.then(|| moved(change, &nullifiers[0], own, randomness)).into_iter().collect();
    let change = if moves.is_empty() { change } else { 0 };
    // The pointer goes first and the saved note next to it: the backup wallet looks for it there.
    let saved = save.map(|(backup, value)| {
        let [saved, pointer] = saving(seed, 0, backup, value, &[rho(1), rho(0)], height, randomness);
        [(backup, pointer), (own, saved)]
    });
    let plain = |(address, value, memo)| (address, Note { value, thing: Thing::NONE, rho: [0; 64], memo, lock: None });
    let pays = to.iter().zip(0..).map(|((address, value, memo), i)| match &shared {
        Some(secret) if i == 1 => (address, *value, escrow::memo(secret)),
        _ => selling.as_ref().map_or((address, *value, *memo), |(address, _, memo)| (address, *value, *memo)),
    });
    let pays = buys.map(|(price, _)| (own, price, [0; MEMO])).into_iter().chain(pays);
    // A swap's pointer back to this wallet goes first and its locked payment next to it, as a saving's do.
    let lock = |(hash, with, height)| Terms::Swap(Lock { hash, height, refund: own.owner, with });
    let pointer = locking.map(|locked| {
        // The very note locked, its memo too, so the pointer opens it.
        let (address, value, memo) = &to[0];
        let note = Note { value: *value, thing: Thing::NONE, rho: rho(1), memo: *memo, lock: Some(lock(locked)) };
        (own, pointer(&note, &note::opening(&note, address, randomness), &address.owner))
    });
    let (outputs, opened) = saved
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
            note.lock = locking.filter(|_| i == 1).map(lock).or(note.lock.take()); // a saving has its own
            if i == 0 {
                note.thing = paying.clone();
                note.lock = note.lock.take().or(selling.as_ref().map(|(_, terms, _)| terms.clone()));
            }
            if i as usize == wanted {
                note.thing = thing.clone(); // the first note after those wanted is the wallet's own
            }
            note.rho = rho(i);
            made(&note, address, buys.filter(|_| i == 0).map(|(_, place)| place), randomness)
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
        carried,
        calls: vec![],
        full: None,
        seals: (0..).flat_map(|i| random(b"seals", i)).take(tx::seals(outs)).collect(),
    };
    let bond = bond.and_then(|bond| posted(seed, bond, &tx, own, randomness));
    let tx = funded(seed, (public, 0), tx, bond, randomness);
    let witness = signed(seed, &tx, inputs, opened, randomness);
    spend::holds(&tx, t_in, &witness).then_some((tx, witness))
}

/// What the proof of `tx` is made from: the wallet's keys, their signature of it, and what it spends and makes.
pub(crate) fn signed(
    seed: &Seed,
    tx: &Tx,
    inputs: Vec<Input>,
    outputs: Vec<spend::Output>,
    randomness: [u8; 32],
) -> Witness {
    let (keys, nk) = (keys::spend(seed), keys::nk(seed));
    let ((ml_dsa, slh_dsa), signature) = (keys::public(&keys), keys::sign(&keys, &tx.id(), randomness));
    let beside = [keys::enroll_cm(&keys), keys::moving(seed)[0]];
    Witness { ml_dsa, slh_dsa, beside, nk, signature, inputs, outputs, call: None }
}

/// What a note put up for sale is made with: an address made for the sale, sealed to this wallet's `own`, its lock and
/// its memo. `rho` is the note's.
fn selling(seed: &Seed, swap: Option<Swap>, rho: &Digest, own: &Address) -> Option<(Address, Terms, [u8; MEMO])> {
    let Some(Swap::Sale { price }) = swap else { return None };
    let sales = sale::Sales::new(seed, keys::Tags::new(seed));
    let (_, owner, owner2) = sales.at(rho);
    Some((Address { kem: own.kem.clone(), owner, owner2 }, sales.terms(rho, price), sale::memo(price)))
}

/// `note` made for `address`, or at `place`, which a seller or a contract named. That one knows the note by other means:
/// what is sealed beside it is for this wallet's own address and says nothing.
pub(crate) fn made(
    note: &Note,
    address: &Address,
    place: Option<[Digest; 2]>,
    randomness: [u8; 32],
) -> (Output, spend::Output) {
    let (mut output, mut inner, mut inner2) = note::seal(note, address, randomness);
    if let Some(place) = place {
        [inner, inner2] = place;
        output.cm = note::commitment(note.value, &note.thing, &note.rho, &inner);
        output.cm2 = note::commitment2(note.value, &note.thing, &note.rho, &inner2);
    }
    (output, spend::Output { value: note.value, thing: note.thing.clone(), inner, inner2 })
}

/// The secret a payment of `coins` shows: a swap's or a saved note's, and `filler` if no coin needs one, as none does
/// that is for sale. `own` is this wallet's address for each coin: a locked coin paid to it is the wallet's own saved
/// note, and one paid to another is spent as its backup, with no secret. `None` if two coins need one.
fn revealed(
    seed: &Seed,
    coins: &[Spent<'_>],
    own: &[Address],
    swap: Option<Swap>,
    filler: [u8; 32],
) -> Option<[u8; 32]> {
    let mut locked = coins
        .iter()
        .zip(own)
        .filter(|((coin, _), address)| coin.note.swap().is_some() && coin.owner == address.owner)
        .map(|(coin, _)| coin);
    match (locked.next(), locked.next()) {
        (None, _) => Some(filler),
        (Some(_), None) if let Some(Swap::Claim(secret)) = swap => Some(secret),
        (Some((coin, _)), None) => Some(*secret(seed, &coin.note.rho)),
        _ => None,
    }
}

/// A lock's hash, the hash it is under, and the height it opens to the payer.
type Locked = ([u8; 32], LockHash, u64);

/// The lock on a payment's locked note, whose `rho` is `rho`, and an escrow's secret, which the arbiter's memo
/// carries: a swap's lock as given, an escrow's and a trade's made from the words and that `rho`.
fn lock_of(seed: &Seed, swap: Option<Swap>, rho: &Digest) -> (Option<Locked>, Option<Zeroizing<[u8; 32]>>) {
    match swap {
        Some(Swap::Lock { hash, with, height }) => (Some((hash, with, height)), None),
        Some(Swap::Escrow { height }) => {
            let secret = escrow::secret(seed, rho);
            (Some((note::locked_by(LockHash::Sha256, &secret), LockHash::Sha256, height)), Some(secret))
        }
        Some(Swap::Trade { height }) => {
            let secret = trade::secret(seed, rho);
            (Some((note::locked_by(LockHash::Sha256, &secret), LockHash::Sha256, height)), None)
        }
        _ => (None, None),
    }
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

/// `tx` with the transparent `coins` as inputs behind the first `after` of those it has, and the `bond` it posts, each
/// signed by its address's keys over the transaction's ID.
pub(crate) fn funded(
    seed: &Seed,
    (coins, after): (&[Public], usize),
    mut tx: Tx,
    bond: Option<(tx::Bond, keys::Spend)>,
    randomness: [u8; 32],
) -> Tx {
    let addresses: BTreeSet<u32> = coins.iter().map(|coin| coin.address).collect();
    let keys: BTreeMap<u32, keys::Spend> = addresses.into_iter().map(|i| (i, keys::transparent(seed, i))).collect();
    let input = |coin: &Public| TInput {
        tx: coin.tx,
        index: coin.index,
        key: (*keys[&coin.address].ml_dsa.verification_key.as_ref()).into(),
        other: keys::t_other(&keys[&coin.address]),
        signature: [0; keys::T_SIGNATURE].into(),
        locked: None,
        fallback: None,
        multi: None,
        unsigned: None,
    };
    tx.t_inputs.splice(after..after, coins.iter().map(input));
    if let Some((bond, owner)) = bond {
        tx.bond = Some(bond);
        tx.own(&owner, randomness);
    }
    let id = tx.id();
    // From `tx::BOTH_FROM` each key signs with its SLH-DSA key as well: seconds an address, its leave carried by the
    // first of its coins alone (`TInput::authorized_after`).
    let mut signed = BTreeSet::new();
    for (input, coin) in tx.t_inputs[after..].iter_mut().zip(coins) {
        let keys = &keys[&coin.address];
        input.signature = keys::t_sign(keys, &id, randomness).into();
        if tx::both_at(tx.not_before) && signed.insert(coin.address) {
            input.fallback = Some(tx::Fallback::sign(keys, &id, randomness));
        }
    }
    tx
}
