//! A trade of a token or an object for a private payment (spec: "Swaps"): two locks to one secret, so neither side
//! takes without the other being able to. The buyer pays the seller a note under a swap's lock, to the SHA-256 of a
//! secret its words make again from the note's `rho`, the buyer's again from a height; the note's memo names the
//! buyer's and the seller's transparent addresses. The seller locks the item at the address that those, the hash and
//! a height [`GAP`] blocks earlier make (`keys::t_locked`): the buyer's with the secret below that height, the
//! seller's again from it. The buyer takes the item, which shows the secret; the seller takes the payment with it.
//! The price and both sides' notes stay private; the item's path is public, and the secret ties the two locks for
//! anyone who looks.

use crate::public::outputs;
use crate::{CHANGE, Came, Ledger, MEMO, Owned, Public, escrow};
use hash::{Digest, Tag, hash};
use keys::{Seed, TAddr};
use note::LockHash;
use std::collections::HashSet;
use std::sync::PoisonError;
use tx::{Asset, TInput, TOutput, Tx, take};
use zeroize::Zeroizing;

/// The blocks between the item's lock opening to the seller and the payment's opening to the buyer: what the seller
/// has, once the buyer took the item and so showed the secret, to take the payment with it. A claim of the payment is
/// not made in the last 12 of them (the wallet's margin on a claim), so 24 are left after the latest claim of the item.
pub const GAP: u64 = 36;

/// What a trade's memo starts with; the buyer's and the seller's transparent addresses follow as text.
const MARK: &[u8] = b"item ";

/// The secret of the trade this wallet paid in the note of this `rho`, made from the words.
#[must_use]
pub fn secret(seed: &Seed, rho: &Digest) -> Zeroizing<[u8; 32]> {
    opens(&escrow::key(seed), rho)
}

/// From the key an escrow's secrets come from, under a name of its own: no trade's secret is an escrow's.
fn opens(key: &Digest, rho: &Digest) -> Zeroizing<[u8; 32]> {
    let digest = Zeroizing::new(hash(Tag::Key, &[b"item", key, rho]));
    Zeroizing::new(std::array::from_fn(|i| digest[i]))
}

/// The memo of a trade's payment: the address that takes the item, `to`, and the one that takes it back, `from`.
#[must_use]
pub fn memo(to: &TAddr, from: &TAddr) -> [u8; MEMO] {
    let text = format!("item {} {}", crate::t_text(to), crate::t_text(from));
    let mut memo = [0; MEMO];
    memo[..text.len()].copy_from_slice(text.as_bytes());
    memo
}

/// The two addresses a trade's memo names, if it is one.
#[must_use]
pub fn terms(memo: &[u8; MEMO]) -> Option<(TAddr, TAddr)> {
    let text = memo.strip_prefix(MARK)?.split(|byte| *byte == 0).next()?;
    let (to, from) = std::str::from_utf8(text).ok()?.split_once(' ')?;
    Some((crate::t_parse(to)?, crate::t_parse(from)?))
}

/// A trade the wallet is in, read off the payment's locked note.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Trade {
    /// The place of the payment's locked note.
    pub place: u64,
    /// Whether this wallet paid: it takes the item with the secret. If not, it sells.
    pub buyer: bool,
    /// The payment.
    pub value: u64,
    /// The SHA-256 of the secret.
    pub lock: [u8; 32],
    /// The height from which the payment is the buyer's again.
    pub height: u64,
    /// The buyer's transparent address, which takes the item.
    pub to: TAddr,
    /// The seller's, which takes it back.
    pub from: TAddr,
}

impl Trade {
    /// The height from which the item is the seller's again: [`GAP`] blocks before the payment is the buyer's.
    #[must_use]
    pub fn until(&self) -> u64 {
        self.height.saturating_sub(GAP)
    }

    /// The address the seller locks the item at.
    #[must_use]
    pub fn at(&self) -> TAddr {
        keys::t_locked(&self.to, &self.from, self.until(), &self.lock)
    }

    /// This wallet's address in it.
    fn ours(&self) -> &TAddr {
        if self.buyer { &self.to } else { &self.from }
    }

    fn encode(&self) -> Vec<u8> {
        let numbers = [&self.place.to_le_bytes()[..], &[u8::from(self.buyer)], &self.value.to_le_bytes()];
        [&numbers.concat()[..], &self.lock, &self.height.to_le_bytes(), &self.to, &self.from].concat()
    }

    fn decode(b: &mut &[u8]) -> Option<Trade> {
        let (place, [buyer]) = (u64::from_le_bytes(*take(b)?), *take::<1>(b)?);
        let (value, lock, height) = (u64::from_le_bytes(*take(b)?), *take(b)?, u64::from_le_bytes(*take(b)?));
        let buyer = match buyer {
            0 => false,
            1 => true,
            _ => return None,
        };
        Some(Trade { place, buyer, value, lock, height, to: *take(b)?, from: *take(b)? })
    }
}

/// A coin at a trade's locked address, with the trade and what it carries: the coin's `address` is this wallet's
/// address in the trade, by its index.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Lock {
    /// The coin.
    pub coin: Public,
    /// The trade it was locked for.
    pub trade: Trade,
    /// The token or object it carries.
    pub asset: Option<Asset>,
}

impl Ledger {
    /// Each trade the wallet is in whose payment is still locked.
    #[must_use]
    pub fn trades(&self) -> Vec<Trade> {
        self.notes.iter().filter_map(|(coin, _)| self.trade(coin)).collect()
    }

    /// The trade whose payment is the note at `place`, with its secret where this wallet holds it: made again from
    /// the words if it paid, shown on the chain when the buyer took the item if it sells.
    #[must_use]
    pub fn trade_at(&self, place: u64) -> Option<(Trade, Option<Zeroizing<[u8; 32]>>)> {
        let (coin, _) = self.notes.iter().find(|(coin, _)| coin.position == place)?;
        let trade = self.trade(coin)?;
        let secret = if trade.buyer {
            Some(opens(&self.viewer.escrow, &coin.note.rho))
        } else {
            self.opened.iter().find(|secret| escrow::unlocks(coin, secret)).map(|secret| Zeroizing::new(*secret))
        };
        Some((trade, secret))
    }

    /// The trade `coin` is the payment of: one this wallet paid, under a lock its words open, or one paid to it, under
    /// SHA-256; its memo naming this wallet's address in it.
    fn trade(&self, coin: &Owned) -> Option<Trade> {
        let lock = coin.note.swap().filter(|lock| lock.with == LockHash::Sha256)?;
        let (to, from) = terms(&coin.note.memo)?;
        let buyer = !self.own(coin) && escrow::unlocks(coin, &opens(&self.viewer.escrow, &coin.note.rho));
        let (place, value, height) = (coin.position, coin.note.value, lock.height);
        let trade = Trade { place, buyer, value, lock: lock.hash, height, to, from };
        ((buyer || self.own(coin)) && self.t_addrs.contains(trade.ours())).then_some(trade)
    }

    /// Takes the tokens and objects a block's `txs` paid to the wallet, the coins locked for its trades, and the
    /// secrets that claims of those locks showed; drops what they `spent`.
    pub(crate) fn traded(&mut self, txs: &[Tx], came: &Came, spent: &HashSet<(Digest, u32)>) {
        let gone = |coin: &Public| spent.contains(&(coin.tx, coin.index));
        // A seller takes the payment with the secret the buyer's claim of the item showed.
        let watched: HashSet<(Digest, u32)> = self.locks.iter().map(|lock| (lock.coin.tx, lock.coin.index)).collect();
        let claims = txs.iter().flat_map(|tx| &tx.t_inputs).filter(|input| watched.contains(&(input.tx, input.index)));
        self.opened.extend(claims.filter_map(|input| input.locked.as_ref()?.secret.ok()));
        self.locks.retain(|lock| !gone(&lock.coin));
        self.items.retain(|(coin, _)| !gone(coin));
        let paid = outputs(&self.t_addrs, txs, came).map(|(coin, asset)| (coin, asset.cloned()));
        let change = outputs(&self.change_addrs, txs, came)
            .map(|(coin, asset)| (Public { address: CHANGE + coin.address, ..coin }, asset.cloned()));
        let sites = self.sites.lock().unwrap_or_else(PoisonError::into_inner).clone();
        let at_sites: Vec<TAddr> = sites.iter().map(|(_, address)| *address).collect();
        let at_sites = outputs(&at_sites, txs, came)
            .map(|(coin, asset)| (Public { address: sites[coin.address as usize].0, ..coin }, asset.cloned()));
        self.items.extend(paid.chain(change).chain(at_sites).filter_map(|(coin, asset)| Some((coin, asset?))));
        for trade in self.trades() {
            let Some(address) = self.t_addrs.iter().position(|own| own == trade.ours()) else { continue };
            let (address, at) = (u32::try_from(address).unwrap_or(u32::MAX), [trade.at()]);
            let locked = outputs(&at, txs, came).map(|(coin, asset)| Lock {
                coin: Public { address, ..coin },
                trade,
                asset: asset.cloned(),
            });
            self.locks.extend(locked.collect::<Vec<_>>());
        }
    }
}

/// A signed transaction that spends the locked `lock` to the wallet's `to`, what it carries with it, less `fee`:
/// the buyer's claim with the secret, `Ok`, or the seller's refund with the lock, `Err`, valid from `height`.
#[must_use]
pub fn unlocked(
    seed: &Seed,
    lock: &Lock,
    secret: Result<[u8; 32], [u8; 32]>,
    (to, fee, height): (TAddr, u64, u64),
    randomness: [u8; 32],
) -> Option<Tx> {
    let keys = keys::transparent(seed, lock.coin.address);
    let (trade, other) = (lock.trade, if lock.trade.buyer { lock.trade.from } else { lock.trade.to });
    let locked = tx::Locked { height: trade.until(), other, secret };
    let input = TInput {
        tx: lock.coin.tx,
        index: lock.coin.index,
        key: (*keys.ml_dsa.verification_key.as_ref()).into(),
        other: keys::t_other(&keys),
        signature: [0; keys::T_SIGNATURE].into(),
        locked: Some(locked),
        fallback: None,
        multi: None,
        unsigned: None,
    };
    let value = lock.coin.value.checked_sub(fee).filter(|value| *value > 0)?;
    let mut tx = crate::public::open(vec![TOutput { value, t_addr: to }], None, fee, height);
    tx.t_inputs = vec![input];
    tx.carried = lock.asset.clone().map(|asset| (0, asset)).into_iter().collect();
    let id = tx.id();
    tx.t_inputs[0].signature = keys::t_sign(&keys, &id, randomness).into();
    if tx::both_at(height) {
        tx.t_inputs[0].fallback = Some(tx::Fallback::sign(&keys, &id, randomness));
    }
    Some(tx)
}

/// The fee of a claim or refund of a lock carrying `asset`, at `scale`, in the block at `height`: what the seller adds
/// to the locked coin so the buyer's claim needs no coin of its own.
#[must_use]
pub fn claim_fee(asset: Option<&Asset>, height: u64, scale: u64) -> Option<u64> {
    let carried = asset.map_or(0, |asset| 1 + 2 + 2 + asset.encode().len());
    let open = tx::open_bytes(1, 1, 1, height) + 8 + keys::T_ADDR + 32 + carried;
    crate::fee_at(0, 0, open, scale)
}

/// Each lock as a saved view lists it.
pub(crate) fn kept(locks: &[Lock]) -> Vec<u8> {
    let each = locks.iter().flat_map(|lock| {
        let asset = lock.asset.as_ref().map_or(vec![0], |asset| [&[1][..], &asset.encode()].concat());
        let coin = crate::ledger::kept(std::slice::from_ref(&lock.coin));
        crate::ledger::chunk(&[coin, lock.trade.encode(), asset].concat())
    });
    each.collect()
}

/// The locks [`kept`] wrote.
pub(crate) fn read(mut b: &[u8]) -> Option<Vec<Lock>> {
    let mut locks = vec![];
    while !b.is_empty() {
        let len = usize::try_from(u64::from_le_bytes(*take(&mut b)?)).ok()?;
        let (mut one, rest) = b.split_at_checked(len)?;
        b = rest;
        let (coin, after) = one.split_at_checked(crate::PUBLIC)?;
        one = after;
        let coin = crate::ledger::coins_in(coin)?.pop()?;
        let trade = Trade::decode(&mut one)?;
        let asset = match take::<1>(&mut one)? {
            [0] => None,
            [1] => Some(Asset::decode(&mut one)?),
            _ => return None,
        };
        one.is_empty().then_some(())?;
        locks.push(Lock { coin, trade, asset });
    }
    Some(locks)
}
