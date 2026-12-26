//! Disclosure (spec: "Disclosure"): the opening of one received note as text, and a period's report of them.

use crate::Owned;
use crate::text::{coded, decoded};
use hash::Digest;
use keys::Seed;
use note::Thing;
use std::ops::Range;
use zeroize::Zeroizing;

/// What shows someone else one payment the wallet received: the opening of the note's commitment (spec:
/// "Disclosure"). It shows the amount, the owner tag paid and, by `rho`, the transaction that paid it. It cannot
/// spend the note, opens no other note and, without `nk`, does not tell when this one is spent.
#[derive(Clone, PartialEq, Eq)]
pub struct Disclosure {
    /// The commitment's place in the tree: where the one shown it looks on the chain.
    pub position: u64,
    /// The coins paid.
    pub value: u64,
    /// What was paid beside them.
    pub thing: Thing,
    /// The owner tag of the address paid.
    pub owner: Digest,
    /// The note's `rho`: [`note::rho`] of the paying transaction's first nullifier and the output's place in it.
    pub rho: Digest,
    pub(crate) r: Zeroizing<Digest>,
}

impl Disclosure {
    /// Discloses `note`, one of `seed`'s wallet. `None` for a locked note: its `r` gives away its nullifier,
    /// and it is half of a swap, not a payment received.
    #[must_use]
    pub fn of(seed: &Seed, note: &Owned) -> Option<Disclosure> {
        let (owner, rho) = (keys::address(seed, note.address).owner, note.note.rho);
        let (value, thing) = (note.note.value, note.note.thing.clone());
        let disclosure = Disclosure { position: note.position, value, thing, owner, rho, r: note.r.clone() };
        note.note.lock.is_none().then_some(disclosure)
    }

    /// The commitment this opens. The payment is shown when the chain holds it at `position`.
    #[must_use]
    pub fn cm(&self) -> Digest {
        note::commitment(self.value, &self.thing, &self.rho, &note::inner(&self.owner, &self.r, None))
    }

    /// As text: `d`, then position, value, amount, asset, owner tag, `rho`, `r` and a four-byte checksum in hex.
    /// Provisional.
    #[must_use]
    pub fn text(&self) -> Zeroizing<String> {
        let numbers = [self.position, self.value, self.thing.amount].map(u64::to_le_bytes).concat();
        Zeroizing::new(coded(
            'd',
            &Zeroizing::new([&numbers[..], &self.thing.asset, &self.owner, &self.rho, &self.r[..]].concat()),
        ))
    }

    /// The disclosure in `text`, or `None` if it is not one or its checksum fails.
    #[must_use]
    pub fn parse(text: &str) -> Option<Disclosure> {
        let bytes = Zeroizing::new(decoded('d', 24 + 4 * 64, text)?);
        let b = &mut bytes.as_slice();
        Some(Disclosure {
            position: u64::from_le_bytes(*tx::take(b)?),
            value: u64::from_le_bytes(*tx::take(b)?),
            thing: Thing { amount: u64::from_le_bytes(*tx::take(b)?), asset: *tx::take(b)? },
            owner: *tx::take(b)?,
            rho: *tx::take(b)?,
            r: Zeroizing::new(*tx::take(b)?),
        })
    }
}

/// A period's payments received, for a tax return or an audit: the disclosure of every plain note among `notes`
/// whose place in the tree is in `positions`, one text a line. The period is given as the tree's sizes before its
/// first block and after its last.
#[must_use]
pub fn report<'a>(
    seed: &Seed,
    notes: impl IntoIterator<Item = &'a Owned>,
    positions: &Range<u64>,
) -> Zeroizing<String> {
    let mut report = Zeroizing::new(String::new());
    let period = notes.into_iter().filter(|note| positions.contains(&note.position));
    for shown in period.filter_map(|note| Disclosure::of(seed, note)) {
        report.push_str(&shown.text());
        report.push('\n');
    }
    report
}
