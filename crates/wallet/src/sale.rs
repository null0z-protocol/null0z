//! A token or an object sold in private (spec: "Private sales"): the seller's note of it, put up under a lock that names
//! the note it is sold for; the offer as text, for whoever may buy; and the purchase, one transaction that makes the
//! seller's note and takes the item. The chain shows a payment like any other each time. Whoever has the offer can tell
//! when the item goes, not to whom.

use crate::ruled::Whose;
use crate::text::{coded, decoded};
use crate::{Coin, Ledger, MEMO, Owned, amount, coins};
use hash::{Digest, Tag, hash};
use keys::{Seed, Tags};
use note::{Note, Terms, Thing};
use tree::NEAR;
use tx::{Asset, Tx, take};
use zeroize::Zeroizing;

/// The first index of the addresses sales are paid to, one made for each: what an offer shows then ties it to no address
/// of the wallet's, and to none of its other sales.
pub(crate) const AT: u32 = 1 << 31;
/// What the memo of a note for sale starts with; the price follows as text.
const MARK: &[u8] = b"sale ";
/// Bytes of an offer but for the record of what it offers.
const FIXED: usize = 4 + 3 * 8 + 6 * 64 + NEAR * 64;

/// What a wallet's sales are made from, and the ways back of what it pays into private contracts
/// ([`ruled`](crate::ruled)), kept by its [`crate::Viewer`]: it finds them, and spends nothing.
#[derive(Clone)]
pub(crate) struct Sales {
    pub(crate) key: Zeroizing<Digest>,
    pub(crate) tags: Tags,
}

/// The hidden halves of the note an item is sold for, which its buyer makes: `inner` and `inner2`.
pub type Place = [Digest; 2];

impl Sales {
    /// Those of `seed`, whose owner tags are `tags`.
    pub(crate) fn new(seed: &Seed, tags: Tags) -> Sales {
        Sales { key: Zeroizing::new(hash(Tag::Key, &[b"sale", seed])), tags }
    }

    /// The address the note for sale of this `rho` is paid to: its index and its two owner tags.
    pub(crate) fn at(&self, rho: &Digest) -> (u32, Digest, Digest) {
        let drawn = hash(Tag::Key, &[b"sale at", &self.key[..], rho]);
        let index = AT | u32::from_le_bytes([drawn[0], drawn[1], drawn[2], drawn[3]]);
        let (owner, owner2) = self.tags.of(index);
        (index, owner, owner2)
    }

    /// The randomness of the note that one is sold for, which no buyer learns.
    fn r(&self, rho: &Digest) -> Zeroizing<Digest> {
        Zeroizing::new(hash(Tag::Key, &[b"sale for", &self.key[..], rho]))
    }

    /// Where the note for sale of this `rho` is paid for: a note of the wallet's address 0.
    fn place(&self, rho: &Digest) -> Place {
        let ((owner, owner2), r) = (self.tags.of(0), self.r(rho));
        [note::inner(&owner, &r, None), note::inner2(&owner2, &r, None)]
    }

    /// The lock of the note of this `rho`, for sale for `price`.
    pub(crate) fn terms(&self, rho: &Digest, price: u64) -> Terms {
        let [inner, inner2] = self.place(rho);
        Terms::Sale(note::sold_for(price, &Thing::NONE, &inner, &inner2))
    }

    /// The note that pays for `sold` in the transaction whose first nullifier is `first`: its place in the tree is
    /// `sold`'s until it has its own.
    fn paid(&self, sold: &Owned, first: &Digest, nk: &Digest) -> Option<Owned> {
        let (owner, owner2) = self.tags.of(0);
        let (r, memo, rho) = (self.r(&sold.note.rho), sold.note.memo, note::rho(first, 0));
        let note = Note { value: price(&memo)?, thing: Thing::NONE, rho, memo, lock: None };
        let cm2 = note::commitment2(note.value, &note.thing, &rho, &note::inner2(&owner2, &r, None));
        let nullifier = note::nullifier(&note, nk, &r);
        let (pool, position, height) = (sold.pool, sold.position, sold.height);
        Some(Owned { pool, position, height, address: 0, owner, note, r, cm2, nullifier, returned: false })
    }
}

/// The memo of a note for sale for `price`, by which the wallet's words alone find the sale again.
pub(crate) fn memo(price: u64) -> [u8; MEMO] {
    let text = [MARK, coins(price).as_bytes()].concat();
    let mut memo = [0; MEMO];
    memo[..text.len()].copy_from_slice(&text);
    memo
}

fn price(memo: &[u8; MEMO]) -> Option<u64> {
    let text = memo.strip_prefix(MARK)?.split(|byte| *byte == 0).next()?;
    amount(std::str::from_utf8(text).ok()?).filter(|price| *price > 0)
}

/// Whether `coin` is a note this wallet put up for sale.
pub(crate) fn selling(coin: &Owned) -> bool {
    coin.address >= AT && matches!(coin.note.lock, Some(Terms::Sale(_)))
}

/// An item for sale, with all that spends it but for the payment, and nothing that says whose it was.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Offer {
    /// The price, in smallest units.
    pub price: u64,
    /// What is sold.
    pub asset: Asset,
    /// The coins its note holds beside it, which go with it.
    pub value: u64,
    /// The pool the note is in, and its place there.
    at: (u32, u64),
    /// The first siblings of its leaf ([`tree::Branches`]).
    near: [Digest; NEAR],
    rho: Digest,
    r: Digest,
    owner: Digest,
    cm2: Digest,
    /// Where the price goes.
    pub place: Place,
}

impl Offer {
    /// The offer as text.
    #[must_use]
    pub fn text(&self) -> String {
        let ((pool, position), [inner, inner2]) = (self.at, &self.place);
        let numbers = [position, self.value, self.price].map(u64::to_le_bytes);
        let digests = [&self.rho[..], &self.r, &self.owner, &self.cm2, inner, inner2].concat();
        let fixed = [&pool.to_le_bytes()[..], numbers.as_flattened(), &digests, self.near.as_flattened()].concat();
        coded('o', &[&fixed[..], &self.asset.encode()].concat())
    }

    /// The offer in `text`, or `None` if it is not one or its checksum fails. Whether the chain holds what it offers is
    /// [`Ledger::offered`]'s to say.
    #[must_use]
    pub fn parse(text: &str) -> Option<Offer> {
        let least = FIXED.checked_add(1)?;
        let len = (text.len() / 2).checked_sub(4).filter(|len| *len >= least)?;
        let bytes = decoded('o', len, text)?;
        let b = &mut bytes.as_slice();
        let pool = u32::from_le_bytes(*take(b)?);
        let [position, value, price] = take::<24>(b)?.as_chunks().0.first_chunk()?.map(u64::from_le_bytes);
        let (rho, r, owner, cm2, place) = (*take(b)?, *take(b)?, *take(b)?, *take(b)?, [*take(b)?, *take(b)?]);
        let near = *take::<{ NEAR * 64 }>(b)?.as_chunks().0.first_chunk()?;
        let asset = Asset::decode(b).filter(|asset| b.is_empty() && asset.amount() > 0 && price > 0)?;
        Some(Offer { price, asset, value, at: (pool, position), near, rho, r, owner, cm2, place })
    }

    /// The note for sale, as its buyer spends it.
    fn coin(&self, height: u64) -> Owned {
        let (thing, r) = (Thing { amount: self.asset.amount(), asset: self.asset.id() }, Zeroizing::new(self.r));
        let lock = Some(Terms::Sale(note::sold_for(self.price, &Thing::NONE, &self.place[0], &self.place[1])));
        let note = Note { value: self.value, thing, rho: self.rho, memo: [0; MEMO], lock };
        // A locked note's nullifier comes from `r`: no `nk` goes in.
        let ((pool, position), owner, cm2, nullifier) =
            (self.at, self.owner, self.cm2, note::nullifier(&note, &self.r, &self.r));
        Owned { pool, position, height, address: 0, owner, note, r, cm2, nullifier, returned: false }
    }
}

impl Ledger {
    /// The notes this wallet has for sale, each with its price.
    pub fn sales(&self) -> impl Iterator<Item = (&Owned, u64)> {
        let sales = self.notes.iter().map(|(coin, _)| coin).filter(|coin| selling(coin));
        sales.filter_map(|coin| Some((coin, price(&coin.note.memo)?)))
    }

    /// The offer of the note for sale at `place`, and how many notes the chain is to take before the offer is good for as
    /// long as the note is for sale: until then it is good for as long as they have not come. `None` for a note not for
    /// sale, or of a thing the wallet does not know.
    #[must_use]
    pub fn offer_of(&self, place: u64) -> Option<(Offer, usize)> {
        let (coin, price) = self.sales().find(|(coin, _)| coin.position == place)?;
        let (_, asset) = self.things().find(|(other, _)| other.nullifier == coin.nullifier)?;
        let (_, path) = self.notes.iter().find(|(other, _)| other.nullifier == coin.nullifier)?;
        let place = self.viewer.sales.as_ref()?.place(&coin.note.rho);
        let offer = Offer {
            price,
            asset: asset?,
            value: coin.note.value,
            at: (coin.pool, coin.position),
            near: *path.first_chunk()?,
            rho: coin.note.rho,
            r: *coin.r,
            owner: coin.owner,
            cm2: coin.cm2,
            place,
        };
        Some((offer, self.branches.get(coin.pool as usize)?.lacks(coin.position)))
    }

    /// The note `offer` offers with its path under this view's root, if the chain holds it: to pay for with
    /// [`Swap::Buy`](crate::Swap::Buy). Whether it was sold since is for the nodes to say.
    #[must_use]
    pub fn offered(&self, offer: &Offer) -> Option<Coin> {
        let coin = offer.coin(self.end.height);
        let path = self.branches.get(coin.pool as usize)?.path(coin.position, &offer.near)?;
        let leaf = tree::leaf(&note::commit(&coin.note, &coin.owner, &coin.r), &coin.cm2);
        tree::holds(&self.anchor_of(coin.pool), &leaf, coin.position, &path).then_some((coin, path))
    }

    /// The notes `txs` pay this wallet for what it sold, each found by the nullifier of the note for sale: what its
    /// buyer sealed to the first output, if anything, is no word of the seller's.
    pub(crate) fn sold(&self, txs: &[Tx]) -> Vec<(Whose, Owned)> {
        let (sales, viewer): (Vec<_>, _) = (self.sales().collect(), &self.viewer);
        let paid = |tx: &Tx| {
            let (sold, _) = sales.iter().find(|(coin, _)| tx.nullifiers.contains(&coin.nullifier))?;
            Some((Whose::Own, viewer.sales.as_ref()?.paid(sold, tx.nullifiers.first()?, &viewer.nk)?))
        };
        if sales.is_empty() { vec![] } else { txs.iter().filter_map(paid).collect() }
    }
}
