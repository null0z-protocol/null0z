//! What a payment from the wallet's notes did beside paying: a token or an object bought, given, put up for sale or taken
//! back, a private contract paid into, called or left. The chain tells no one, the wallet itself included, so it is kept
//! with the payment ([`Paid::deed`]) in the wallet's store alone, and the 24 words do not bring it back.

use crate::ruled::Calling;
use crate::{Ledger, Paid, Passing, Payment, Swap};
use hash::Digest;
use note::Terms;
use tx::take;

/// What was done.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Act {
    /// Something for sale, for its price.
    Bought,
    /// To another's address.
    Given,
    /// Put up for sale.
    Offered,
    /// Taken back from its sale.
    Back,
    /// Coins, and perhaps a thing, into a private contract.
    PaidIn,
    /// A private contract, as its rule allows.
    Called,
    /// What was paid into a private contract, once its height came.
    TakenBack,
}

/// Each with its word, in the order the store counts them.
#[rustfmt::skip]
const WORDS: [(Act, &str); 7] = [
    (Act::Bought,    "bought"),
    (Act::Given,     "given"),
    (Act::Offered,   "offered"),
    (Act::Back,      "back"),
    (Act::PaidIn,    "paid_in"),
    (Act::Called,    "called"),
    (Act::TakenBack, "taken_back"),
];

impl Act {
    /// Its word.
    #[must_use]
    pub fn word(self) -> &'static str {
        WORDS.iter().find(|(act, _)| *act == self).map_or("", |(_, word)| word)
    }

    /// Whether it was done with a private contract.
    #[must_use]
    pub fn ruled(self) -> bool {
        matches!(self, Act::PaidIn | Act::Called | Act::TakenBack)
    }
}

/// What a payment did beside paying.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Deed {
    /// What.
    pub act: Act,
    /// With what (`tx::Asset::id`), all zeros with coins alone.
    pub asset: Digest,
    /// How much of it: 1 of an object.
    pub much: u64,
    /// The price paid or asked, or 0.
    pub price: u64,
    /// What left the private balance beside the fee.
    pub amount: u64,
    /// What came to it: `got` less `amount` and the fee is what the balance changed by. One of the two is 0.
    pub got: u64,
}

/// A deed in the store: its payment's place in the list and its fields.
const KEPT: usize = 4 + 1 + 64 + 4 * 8;

impl Deed {
    /// `lost` went to others or under a lock, and `freed` was under one, so in no balance.
    fn new(act: Act, (asset, much): (Digest, u64), price: u64, lost: u64, freed: u64) -> Deed {
        Deed { act, asset, much, price, amount: lost.saturating_sub(freed), got: freed.saturating_sub(lost) }
    }

    /// What `pay` does beside paying, if that needs a line of its own.
    #[must_use]
    pub fn of(ledger: &Ledger, pay: &Payment<'_>) -> Option<Deed> {
        let others = pay.to.iter().filter(|(address, ..)| !own(ledger, &address.owner)).map(|(_, value, _)| *value);
        let (another, given) = (others.clone().next().is_some(), others.fold(0, u64::saturating_add));
        let notes = || pay.coins.iter().map(|(coin, _)| &coin.note);
        // A note a contract held, or one for sale: a payment spends no two.
        let locked = notes().find(|note| matches!(note.lock, Some(Terms::Rule(_) | Terms::Sale(_))));
        let ruled = locked.is_some_and(|note| matches!(note.lock, Some(Terms::Rule(_))));
        let (act, price, lost) = match (&pay.swap, &pay.passing) {
            (Some(Swap::Buy { price, .. }), _) => (Act::Bought, *price, *price),
            // Its own address for the sale, whichever is named.
            (Some(Swap::Sale { price }), _) => {
                (Act::Offered, *price, pay.to.iter().map(|(_, value, _)| *value).fold(0, u64::saturating_add))
            }
            (None, _) if ruled => (Act::TakenBack, 0, given),
            (None, Some(Passing::Paid(_))) if another => (Act::Given, 0, given),
            (None, Some(Passing::Paid(_))) if locked.is_some() => (Act::Back, 0, 0),
            _ => return None,
        };
        let held = locked.into_iter().chain(notes()).map(|note| &note.thing).find(|thing| thing.amount > 0);
        let much = |held: u64| if let Some(Passing::Paid(much)) = pay.passing { much } else { held };
        let thing = held.map_or(([0; 64], 0), |thing| (thing.asset, much(thing.amount)));
        Some(Deed::new(act, thing, price, lost, locked.map_or(0, |note| note.value)))
    }

    /// What `calling` does to this wallet: coins and a thing into a contract, or what a call takes out of it or brings.
    #[must_use]
    pub fn called(ledger: &Ledger, calling: &Calling<'_>) -> Deed {
        let taken = || calling.taken.iter().flatten().map(|(_, (coin, _))| &coin.note);
        let others = calling.to.iter().filter(|(address, ..)| !own(ledger, &address.owner));
        let goes = calling.next.iter().flatten().map(|goes| (goes.value, goes.amount));
        let goes = goes.chain(others.map(|(_, value, amount, _)| (*value, *amount)));
        let (lost, gone) = goes.fold((0, 0), |(value, amount), (more, of)| (value + more, amount + of));
        let (freed, held) =
            taken().fold((0, 0), |(value, amount), note| (value + note.value, amount + note.thing.amount));
        let act = if taken().next().is_some() { Act::Called } else { Act::PaidIn };
        let much = u64::abs_diff(gone, held);
        Deed::new(act, (if much > 0 { calling.asset() } else { [0; 64] }, much), 0, lost, freed)
    }
}

/// Whether `owner` is an address of the wallet's.
fn own(ledger: &Ledger, owner: &Digest) -> bool {
    ledger.viewer.addresses.iter().any(|(_, tag, _)| tag == owner)
}

/// The deeds of `paid`, each after its payment's place in the list: nothing at all where there are none, so a list
/// without one is kept as it was before there were deeds.
pub(crate) fn kept(paid: &[Paid]) -> Vec<u8> {
    let each = (0u32..).zip(paid).filter_map(|(at, paid)| Some((at, paid.deed?)));
    let each = each.flat_map(|(at, deed)| {
        let act = WORDS.iter().position(|(act, _)| *act == deed.act).and_then(|act| u8::try_from(act).ok());
        let numbers = [deed.price, deed.amount, deed.got].map(u64::to_le_bytes);
        let (at, act) = (at.to_le_bytes(), [act.unwrap_or(u8::MAX)]);
        [&at[..], &act, &deed.asset, &deed.much.to_le_bytes(), numbers.as_flattened()].concat()
    });
    each.collect()
}

/// Gives each of `paid` the deed [`kept`] wrote for it: `None` if `b` is torn.
pub(crate) fn read(paid: &mut [Paid], b: &[u8]) -> Option<()> {
    let (each, torn) = b.as_chunks::<KEPT>();
    for b in each {
        let b = &mut &b[..];
        let (at, [act], asset) = (u32::from_le_bytes(*take(b)?), *take(b)?, *take(b)?);
        let [much, price, amount, got] = take::<32>(b)?.as_chunks().0.first_chunk()?.map(u64::from_le_bytes);
        let (act, _) = *WORDS.get(usize::from(act))?;
        paid.get_mut(at as usize)?.deed = Some(Deed { act, asset, much, price, amount, got });
    }
    torn.is_empty().then_some(())
}
