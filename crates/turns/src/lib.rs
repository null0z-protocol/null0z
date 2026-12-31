//! When relays make the blocks (spec: "Final blocks"): which kind a block is, the turn and the step of time it is in,
//! in what order relays propose it, and the chance no maker of a block can choose.
//!
//! The rules alone, each a function of headers, the clock and the relays' coins, and [`Course`], what a node or a
//! wallet keeps of them from block to block. The votes that make a block final are `finality`'s; nothing here knows a
//! state or a network.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use chain::{Header, TARGET};
use hash::{Digest, Tag, hash};
use known::Known;
use std::collections::VecDeque;
use std::ops::Range;
use zeroize::Zeroizing;

mod course;
mod kept;
mod known;
mod saved;

pub use course::{Before, Course, Settling, TAKEN};
pub use kept::Kept;

/// Seconds of a turn: at most one block is final in each. 1 on the test network. Provisional.
pub const TURN: u64 = if TARGET < 60 { 1 } else { 10 };
/// Seconds a relay's clock may be behind a block's turn and still take it. Provisional.
pub const AHEAD: u64 = 3;
/// Seconds after the last final block, one of the relays', from which mined blocks carry payments again: 15 minutes, 10
/// on the public test network and one on the test network. That is as far as a block may be dated ahead of the clocks
/// (`chain::FUTURE_LIMIT`) and five minutes for the rounds that relays which are there may lose by chance over one
/// block while a third are away. Provisional.
pub const ALONE: u64 = match TARGET {
    ..60 => 60,
    60 => 600,
    _ => 900,
};
/// The same after a mined one, as the last is when relays begin to make the blocks: an hour, two minutes on the test
/// network, for the time between two mined blocks is often long by chance. Provisional.
pub const MINED: u64 = if TARGET < 60 { 120 } else { 3_600 };
/// Seconds for which a node that is no archive keeps the proofs of a block's payments, at least, and longer while the
/// block is not final. A node that was away then and hears of the block later takes it by the votes. Provisional.
pub const KEPT: u64 = if TARGET < 60 { 60 } else { 3_600 };
/// Seconds between two places of the draw. Provisional.
pub const PLACE: u64 = if TARGET < 60 { TARGET } else { 60 };
/// Places whose relays are drawn together: as many as a pay period has.
pub const EPOCH: u64 = money::WEEK * TARGET / PLACE;
/// How many places after the last one due before a step the value lies that code reads for it. So many that who holds
/// every one of them, and so knows the value before a draw is laid, is hardly ever found. Provisional.
pub const PLACES: u64 = 30;
/// How many places before a block its voters' coins are read: a relay that knew every link until then could still try
/// amounts for the best draw. Provisional.
pub const STOOD: u64 = 60;
/// Links in a relay's chain, one for each place: 19 years of them, about as long as its chain of checks lasts, and four
/// terms on the test network. A bond renews itself at its term's end and keeps its chain, and only a word that its
/// owner's coin signs brings another. Provisional.
pub const LINKS: u64 = if TARGET < 60 { 4 * money::TERM / money::WEEK * EPOCH } else { 10_080_000 };
const _: () = assert!(LINKS >= (money::TERM / money::WEEK + 2) * EPOCH, "a chain lasts a term");
/// How far below the last link its relay showed a link still counts, or below the end before the first: the most hashes
/// that checking one takes. Two years of places: a relay with one place in 30,000 goes that long without one in 5 of
/// 10^17 cases. Provisional.
pub const SILENT: u64 = if TARGET < 60 { 8 * EPOCH } else { 1_128_960 };

/// A link of a relay's chain.
pub type Link = [u8; 64];

/// A relay that votes, by name, and its coins.
pub type Voter = ([u8; 32], u64);

/// What a block is, from the height on at which relays make the blocks.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    /// A relay's block: it carries payments, and is final once voted.
    Relayed,
    /// A mined block with its reward and no payments.
    Ticket,
    /// A mined block with payments, since no block has become final for so long ([`opens`]).
    Back,
}

/// The time from which mined blocks carry payments, `last` being the final block that counts: the one a block's header
/// names, or for a relay's vote the last it knows itself, since whoever mines a block may name an older one in it. Any
/// time if there is none.
#[must_use]
pub fn opens(last: Option<&Header>) -> u64 {
    last.map_or(0, |last| last.time.saturating_add(if last.difficulty == 0 { ALONE } else { MINED }))
}

/// What the block of header `h` is, mined ones carrying payments from the time `opens` ([`opens`]) by the final block it
/// names. By the headers alone and not by what a node has heard, so every node answers alike. No mined block has
/// difficulty 0 (`chain::meets`).
#[must_use]
pub fn kind(h: &Header, opens: u64) -> Kind {
    match h.difficulty {
        0 => Kind::Relayed,
        _ if h.time >= opens => Kind::Back,
        _ => Kind::Ticket,
    }
}

/// The final block that the header `h` names as one before it: a relay's stands on it, a mined one says which.
#[must_use]
pub fn before(h: &Header) -> Digest {
    if h.difficulty == 0 { h.prev } else { h.last }
}

/// Whether a relay's block may have this `time`, `turn` being that of the relays' last one: a turn's start, and later.
/// A mined block between them may be dated ahead of every clock, so its time binds no relay.
#[must_use]
pub fn begins(time: u64, turn: u64) -> bool {
    time.is_multiple_of(TURN) && time > turn
}

/// Of `whole`, what a block may hold in the time from the one before it, of the time `before`: a step's room, dealt out
/// over its turns, one turn's at least and the whole step's at most.
#[must_use]
pub fn room(whole: u64, before: u64, time: u64) -> u64 {
    let all = TARGET / TURN;
    let turns = (time.saturating_sub(before) / TURN).clamp(1, all);
    whole / all * turns + whole % all * turns / all
}

/// Whether the turn that begins at `time` is the first of its step by the clock. A relay's block of that one has a whole
/// step's room for one transaction alone, so that one too large for a turn finds its way in however busy the chain is; a
/// step then carries twice its rate at most.
#[must_use]
pub fn wide(time: u64) -> bool {
    time % TARGET < TURN
}

/// Whether a relay whose clock says `now` takes a new block of this `time`: it is of the turn that runs or the one
/// before it. By the clock alone, whatever the block before is dated: else blocks could run ahead of every clock, or
/// one be dated before a place that is open, and settle nothing.
#[must_use]
pub fn timely(time: u64, now: u64) -> bool {
    now < time.saturating_add(2 * TURN) && time <= now.saturating_add(AHEAD)
}

/// The last mined block that carries payments before relays make the blocks: what steps and places are counted from.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Anchor {
    /// Its height.
    pub height: u64,
    /// Its time.
    pub time: u64,
}

impl Anchor {
    /// The height a block of this `time` is at, on a block at the height `before`: a step of a target's length, counted
    /// on from this block, so that locks and terms keep their numbers. Never lower than the one before, for a mined
    /// block's time may be.
    #[must_use]
    pub fn step(&self, before: u64, time: u64) -> u64 {
        before.max(self.height.saturating_add(time.saturating_sub(self.time) / TARGET))
    }

    /// The time from which `place` is open, once every one before it is settled.
    #[must_use]
    pub fn due(&self, place: u64) -> u64 {
        self.time.saturating_add(place.saturating_add(1).saturating_mul(PLACE))
    }

    /// The first place whose value code may read for the step at `height`, one above this block's; the next one with
    /// a link if that one has none.
    #[must_use]
    pub fn reads(&self, height: u64) -> u64 {
        // Those due before the step begins, less one, is the last of them.
        let before = height.saturating_sub(self.height).saturating_mul(TARGET).div_ceil(PLACE).saturating_sub(1);
        before.saturating_add(PLACES - 1)
    }
}

/// The voter that `lot` falls on, each as likely as its part of `coins`; none if there are no coins.
fn falls(lot: &Digest, coins: &[u64]) -> Option<usize> {
    let all: u128 = coins.iter().copied().map(u128::from).sum();
    let mut left = u128::from_le_bytes(*lot.first_chunk()?).checked_rem(all)?;
    coins.iter().position(|&coins| match left.checked_sub(u128::from(coins)) {
        Some(rest) => {
            left = rest;
            false
        }
        None => true,
    })
}

/// In what order voters with these `coins` propose the block after the final one that is `number`th, by the draw's
/// `value` a while before it ([`Draw::lagged`]): each next one by its part of the coins still to be placed. A decision
/// that goes through all of them begins again at the first. Whoever made that block could not choose it,
/// for its ID is no part of it.
#[must_use]
pub fn order(value: &Digest, number: u64, coins: &[u64]) -> Vec<usize> {
    let mut left = coins.to_vec();
    let lot = |at: usize| hash(Tag::Order, &[value, &number.to_le_bytes(), &(at as u64).to_le_bytes()]);
    let mut order = Vec::with_capacity(coins.len());
    while let Some(next) = falls(&lot(order.len()), &left) {
        left[next] = 0;
        order.push(next);
    }
    order
}

/// Whose `place` is, among voters with these `coins`, by the `value` its epoch is drawn with ([`Draw::draws`]).
#[must_use]
pub fn holder(value: &Digest, place: u64, coins: &[u64]) -> Option<usize> {
    falls(&hash(Tag::Place, &[value, &place.to_le_bytes()]), coins)
}

/// The link above `link` in the chain of the relay `name`.
fn above(name: &[u8; 32], link: &Link) -> Link {
    hash(Tag::PlaceLink, &[name, link])
}

/// The link `down` below the end of the chain that the relay `name` makes from `seed`: the end itself at 0, which its
/// bond's word carries. The seed is secret, and so is every link until its place is open.
#[must_use]
pub fn link(name: &[u8; 32], seed: &Link, down: u64) -> Zeroizing<Link> {
    hashed(name, seed, LINKS.saturating_sub(down))
}

/// The link so many `times` above `link`. Those between are secret too, so each is wiped as the next is made.
fn hashed(name: &[u8; 32], link: &Link, times: u64) -> Zeroizing<Link> {
    let mut link = Zeroizing::new(*link);
    for _ in 0..times {
        let next = Zeroizing::new(above(name, &link));
        link.copy_from_slice(&next[..]);
    }
    link
}

/// A relay's chain of links as the blocks know it.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Links {
    /// The place its first link is for.
    from: u64,
    /// Until when the word was good that carried its end: what its relay makes it from (`keys::Identity::links`).
    until: u64,
    /// The last link shown and how far below the end it lies: the end itself at first.
    last: (u64, Link),
}

impl Links {
    /// The chain that ends in `end`, which a word good `until` then carried, its first link for the place `from`.
    #[must_use]
    pub fn new((end, until): (Link, u64), from: u64) -> Links {
        Links { from, until, last: (0, end) }
    }

    /// How far below the end the link for `place` lies ([`link`]), if the chain has one that counts: none further than
    /// [`SILENT`] below the last one shown.
    #[must_use]
    pub fn down(&self, place: u64) -> Option<u64> {
        let down = place.checked_sub(self.from)?.saturating_add(1);
        (down <= LINKS && down.saturating_sub(self.last.0) <= SILENT).then_some(down)
    }

    /// Takes the `link` that the relay `name` shows for `place`, if it is that place's: it hashes up to the last one
    /// shown. A place has one link whatever became of those before it, so a relay cannot count its turns anew. Whether
    /// the place is the relay's is not seen here: `name` is the one [`holder`] finds, never one a block or a peer names.
    pub(crate) fn take(&mut self, name: &[u8; 32], place: u64, link: &Link, known: &Known) -> bool {
        let Some(down) = self.down(place) else { return false };
        let (shown, last) = self.last;
        let hashes = || (shown..down).fold(*link, |link, _| above(name, &link)) == last;
        let fits = down > shown && known.leads((*name, *link, down - shown, last), hashes);
        if fits {
            self.last = (down, *link);
        }
        fits
    }
}

/// The draw as the blocks have it: its value now and as each of the last [`PLACES`] places came, oldest first,
/// the place it is at, and the first step code cannot read yet.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Draw {
    value: Digest,
    past: VecDeque<Digest>,
    place: u64,
    unread: u64,
}

impl Draw {
    /// The draw as it begins, on `anchor` and with the `value` code reads of it.
    #[must_use]
    pub fn new(anchor: &Anchor, value: Digest) -> Draw {
        Draw { value, past: VecDeque::new(), place: 0, unread: anchor.height + 1 }
    }

    /// The first place not settled.
    #[must_use]
    pub fn place(&self) -> u64 {
        self.place
    }

    /// The value now.
    #[must_use]
    pub fn value(&self) -> &Digest {
        &self.value
    }

    /// The value as it was [`PLACES`] places ago, or at the anchor if there were fewer: what [`order`] goes by. By the
    /// value now, the relay whose link the last block holds could pick who proposes next by showing it or not.
    #[must_use]
    pub fn lagged(&self) -> &Digest {
        self.past.front().unwrap_or(&self.value)
    }

    /// The place a block of this `time` settles, with its link or without: the first that is not settled, if it is
    /// open by then. One a block, so no later link is ever seen while an earlier place is open.
    #[must_use]
    pub fn open(&self, anchor: &Anchor, time: u64) -> Option<u64> {
        (time >= anchor.due(self.place)).then_some(self.place)
    }

    /// Settles the place it is at, by its `link` or by none, which leaves the value as it is. Returns the heights whose
    /// steps code can read from now on, all with the value now.
    pub fn settle(&mut self, anchor: &Anchor, link: Option<&Link>) -> Range<u64> {
        let from = self.unread;
        self.past.push_back(self.value);
        if self.past.len() as u64 > PLACES {
            self.past.pop_front();
        }
        if let Some(link) = link {
            self.value = hash(Tag::PlaceValue, &[&self.value, link]);
            while anchor.reads(self.unread) <= self.place {
                self.unread += 1;
            }
        }
        self.place += 1;
        from..self.unread
    }

    /// The epoch whose places are drawn by the value and the relays as they are now, if one is: the one after next,
    /// once the last place of an epoch is settled. The first two are drawn at the anchor.
    #[must_use]
    pub fn draws(&self) -> Option<u64> {
        (self.place > 0 && self.place.is_multiple_of(EPOCH)).then(|| self.place / EPOCH + 1)
    }
}

/// The relays that vote and their coins, as they stood after each of the last [`STOOD`] places and before the first of
/// them, oldest first, each list with how many of those it stood for. Votes, places and [`order`] go by the oldest list
/// whole, its names and their order too, so nothing that moves a relay's coins can be chosen once the draw it would
/// change is known: no payment to a bond, no bond posted, renamed or ended, and no cut.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Voters(VecDeque<(Vec<Voter>, u64)>);

impl Voters {
    /// The voters as they stand at the anchor: they count until [`STOOD`] places are settled.
    #[must_use]
    pub fn new(now: Vec<Voter>) -> Voters {
        Voters(VecDeque::from([(now, 1)]))
    }

    /// Those that count.
    #[must_use]
    pub fn counted(&self) -> &[Voter] {
        self.0.front().map_or(&[], |(list, _)| list)
    }

    /// Whether any list has this relay: one that counts, or one that will.
    #[must_use]
    pub fn has(&self, name: &[u8; 32]) -> bool {
        self.0.iter().any(|(list, _)| list.iter().any(|(of, _)| of == name))
    }

    /// Takes the voters as they stand `now`, after a block that settled a place.
    pub fn settle(&mut self, now: Vec<Voter>) {
        match self.0.back_mut() {
            Some((list, stood)) if *list == now => *stood += 1,
            _ => self.0.push_back((now, 1)),
        }
        if self.0.iter().map(|(_, stood)| stood).sum::<u64>() > STOOD + 1
            && let Some((_, stood)) = self.0.front_mut()
        {
            *stood -= 1;
            if *stood == 0 {
                self.0.pop_front();
            }
        }
    }
}

#[cfg(test)]
mod tests;
