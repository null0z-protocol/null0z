//! The relays' bonds as the chain holds them (spec: "How a relay is paid"): no coin anyone can spend, but an entry
//! from its posting to its return. A node, a wallet and the explorer keep them by these same rules.
//!
//! An entry's end falls on a period's end. There it is renewed for a [`term`], or returned in two notes whose seals its
//! posting carried: what it holds less the pay a wrong may still take, then the rest a [`hold`] later.
//! Only its pay joins it meanwhile. A block's order: its postings and changes, its wrongs, the period's pay, the ends.
//!
//! A relay that voted twice loses part of its bond: a hundredth, or three times the part of all the bonds that did so
//! within a [`hold`] if that is more, so that a third of them together lose everything. An entry answers for
//! the votes of each name it had, and for as long, whatever it is called now.
//!
//! Once relays make the blocks a height is a step of time: it may have many blocks, what falls due in it comes before
//! them, and the relays that vote are those of a list some places old ([`Bonds::steps`]). A name a bond gives up is
//! still its own then until no such list has it.

use crate::checks::{Checks, Name, STRETCHES};
use crate::wrong::{Proof, Wrong};
use hash::Digest;
use keys::TAddr;
use std::collections::{BTreeMap, BTreeSet};
use tx::{Bond, Entry, Tx, take};

/// What a return needs to be minted at any value: its `rho` and both commitments' `inner`.
type Sealed = [Digest; 3];

/// The most names an entry keeps that it had: a rename beyond it waits until one is a [`hold`] old.
const NAMES: usize = 8;

/// The end of a name's time while a list of voters still has it.
const LISTED: u64 = u64::MAX;

/// The block that names the first decision: whoever is registered after it may vote. The tests begin far on, so that
/// both rules of an end are met in them.
const FIRST: u64 = if cfg!(test) { 1 << 40 } else { money::VOTES_FROM.saturating_sub(money::BACK) };

/// The fewest reports in a period by which a relay that passed none loses its place: one a stretch is to be expected,
/// so a quarter of a period's (provisional).
const JUDGED: u64 = STRETCHES.div_ceil(4);

/// The height from which bonds have short terms (`money::SHORT_FROM`). The tests have one past those of the rules
/// before it.
const SHORT: u64 = if cfg!(test) { 1 << 41 } else { money::SHORT_FROM };

/// A bond's term if it is posted or renewed in block `height`.
#[must_use]
pub fn term(height: u64) -> u64 {
    if height < SHORT { money::TERM } else { money::SHORT_TERM }
}

/// How many blocks a wrong is punished for in block `height`, however old it is, and how long after a return in it the
/// second one comes.
#[must_use]
pub fn hold(height: u64) -> u64 {
    if height < SHORT { money::HOLD } else { money::SHORT_HOLD }
}

/// What a bond lost for a wrong vote.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Cut {
    /// The height of the last final block as the vote was given.
    pub at: u64,
    /// What the bond held when it was first cut for it.
    pub held: u64,
    /// What was taken of that so far.
    pub taken: u64,
}

/// A bond the chain holds.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Held {
    /// The relay's name.
    pub name: Name,
    /// The address whose key signs the owner's changes.
    pub owner: TAddr,
    /// The height of its next end: its renewal or first return, or once `returning` its second.
    pub end: u64,
    /// What it held when it was posted or last renewed.
    pub posted: u64,
    /// What it holds: the bond and its pay.
    pub value: u64,
    /// The height its name has been registered since.
    pub since: u64,
    /// The top of the chain of checks the relay's word carried, and the word's time, which seeds that chain.
    pub top: ([u8; 32], u64),
    /// Whether its owner asked for no renewal.
    pub leaving: bool,
    /// Whether its owner took its name off the registry.
    pub revoked: bool,
    /// Whether its first return is minted: it is no relay's bond now, and its name is free.
    pub returning: bool,
    /// Its pay a wrong may still take: the height it came at, the name that earned it and the amount.
    pub pays: Vec<(u64, Name, u64)>,
    /// The names it had: each with the block that gave it and the one that took it. A vote is by the name the bond had
    /// after the last final block. A name some list of voters still has goes on to `LISTED`.
    pub names: Vec<(Name, u64, u64)>,
    /// What its last wrong vote cost it.
    pub cut: Option<Cut>,
    /// The end of the chain of links for the draw that the relay's word carried, if it did.
    pub links: Option<Digest>,
    returns: [Sealed; 2],
}

impl Held {
    /// What counts for its relay: what was posted, so its pay of a term counts from the next, or less once a wrong
    /// took pay it was renewed with.
    #[must_use]
    pub fn counts(&self) -> u64 {
        self.posted.min(self.value)
    }

    /// Whether its relay is registered by it.
    #[must_use]
    pub fn live(&self) -> bool {
        !self.revoked && !self.returning
    }

    /// Its pay that a wrong of the relay `name` proved in block `height` takes.
    fn owed(&self, name: &Name, height: u64) -> u64 {
        let pays = self.pays.iter().filter(|(at, of, _)| of == name && at.saturating_add(hold(height)) > height);
        pays.map(|(.., amount)| amount).sum()
    }

    /// Whether it was registered by `name` after block `height`, or a list of voters still had it by that name.
    fn was(&self, name: &Name, height: u64) -> bool {
        let had = self.names.iter().any(|(of, from, to)| of == name && (*from..*to).contains(&height));
        had || self.live() && self.since <= height && self.name == *name
    }

    /// The name it was registered by after block `height`.
    fn name_at(&self, height: u64) -> Option<&Name> {
        let had = self.names.iter().find(|(_, from, to)| (*from..*to).contains(&height)).map(|(name, ..)| name);
        had.or_else(|| (self.live() && self.since <= height).then_some(&self.name))
    }

    /// The names it had that a wrong vote proved in block `height` may still be of.
    fn had(&self, height: u64) -> impl Iterator<Item = &(Name, u64, u64)> {
        self.names.iter().filter(move |(.., to)| may(to.saturating_sub(1), height))
    }

    /// Block `height` takes its name, if it has one: at once, or, where heights are `steps`, once no list of voters has
    /// it ([`Bonds::unlisted`]).
    fn unnamed(&mut self, height: u64, steps: bool) {
        self.names = self.had(height).copied().collect();
        if self.live() && (steps || self.since < height) {
            self.names.push((self.name, self.since, if steps { LISTED } else { height }));
        }
    }

    /// Whether a wrong vote shown later than what falls due at `height` may still take of it: one by a name it had, or
    /// another's, by which its own cut grows. Where heights are `steps` the blocks of this one are still to come.
    fn answers(&self, height: u64, steps: bool) -> bool {
        let next = if steps { height } else { height.saturating_add(1) };
        // One whose name ended by the first decision's block voted in none.
        let voted = |(.., to): &(Name, u64, u64)| steps || *to > FIRST;
        self.cut.is_some_and(|cut| may(cut.at, next)) || self.had(height).any(voted)
    }

    /// The step from which no wrong vote may take of it any more, or the one after `height` while a list of voters has
    /// a name of it.
    fn free(&self, height: u64) -> u64 {
        let named = self.names.iter().map(|(.., to)| to.saturating_sub(1)).max();
        let last = named.max(self.cut.map(|cut| cut.at)).unwrap_or(height);
        if last == LISTED - 1 {
            return height + 1;
        }
        // By the longer time, or by the shorter once that is in force.
        let by = |from: u64, hold: u64| from.max(last.saturating_add(hold + 1));
        by(0, money::HOLD).min(by(SHORT, money::SHORT_HOLD))
    }

    /// Takes `amount` or all it holds in block `height`, of its pay still held first. Returns what it took.
    fn lose(&mut self, amount: u64, height: u64) -> u64 {
        let taken = amount.min(self.value);
        self.value -= taken;
        self.pays.retain(|(came, ..)| came.saturating_add(hold(height)) > height);
        let mut left = taken;
        for (.., pay) in &mut self.pays {
            let part = left.min(*pay);
            (*pay, left) = (*pay - part, left - part);
        }
        self.pays.retain(|(.., pay)| *pay > 0);
        taken
    }
}

/// Whether a wrong vote given when the last final block was at height `at` may still be shown in a block at `height`:
/// the one rule of how long a bond answers for one, for what takes it and for what gives the bond back.
#[must_use]
pub fn may(at: u64, height: u64) -> bool {
    at.saturating_add(hold(height)) >= height
}

/// Every bond the chain holds.
#[derive(Clone, Default, PartialEq, Eq, Debug)]
pub struct Bonds {
    held: BTreeMap<Entry, Held>,
    /// The entries by their next end.
    ends: BTreeSet<(u64, Entry)>,
    /// Whether a height is a step of time ([`Bonds::steps`]).
    steps: bool,
}

/// What a block did to the bonds.
#[derive(Default, PartialEq, Eq, Debug)]
pub struct Step {
    /// Each entry it changed as it was before, or none for one it posted: what [`Bonds::undo`] takes.
    pub before: Vec<(Entry, Option<Held>)>,
    /// The returns it minted.
    pub minted: Vec<Return>,
    /// What its wrongs took, for the relays' pool.
    pub taken: u64,
}

/// A return the chain minted: a note its posting sealed, at what the entry held. Its value and its commitment enter
/// its pool in the block after the one that minted it, so nothing that block's miner has yet to know is in its
/// header, and this is kept between the two.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Return {
    /// The entry it returns.
    pub entry: Entry,
    /// Which of its two returns.
    pub index: u8,
    /// The pool it enters, the newest at the block after the one that minted it.
    pub pool: u32,
    /// The value, which the sealed note gives as the value posted.
    pub value: u64,
    /// Its first commitment, for the tree.
    pub cm: Digest,
    /// Its second.
    pub cm2: Digest,
}

impl Return {
    /// The return as bytes, for a saved state or undo.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let numbers = [&[self.index][..], &self.pool.to_le_bytes(), &self.value.to_le_bytes()].concat();
        [&self.entry[..], &numbers, &self.cm, &self.cm2].concat()
    }

    /// The return [`Return::encode`] wrote, from the front of `b`.
    #[must_use]
    pub fn decode(b: &mut &[u8]) -> Option<Return> {
        let (entry, [index], pool) = (*take(b)?, *take::<1>(b)?, u32::from_le_bytes(*take(b)?));
        Some(Return { entry, index, pool, value: u64::from_le_bytes(*take(b)?), cm: *take(b)?, cm2: *take(b)? })
    }
}

impl Bonds {
    /// The entry `at`.
    #[must_use]
    pub fn get(&self, at: &Entry) -> Option<&Held> {
        self.held.get(at)
    }

    /// Every entry, in order of where it was posted.
    pub fn iter(&self) -> impl Iterator<Item = (&Entry, &Held)> {
        self.held.iter()
    }

    /// The relays registered now, each with its entry, in order of name.
    #[must_use]
    pub fn registered(&self) -> Vec<(Entry, &Held)> {
        let live = self.held.iter().filter(|(_, bond)| bond.live());
        let names: BTreeMap<Name, (Entry, &Held)> = live.map(|(at, bond)| (bond.name, (*at, bond))).collect();
        names.into_values().collect()
    }

    /// Each relay registered now and what it counts, for [`Checks::hold`].
    #[must_use]
    pub fn counts(&self) -> Vec<(Name, u64)> {
        self.registered().into_iter().map(|(_, held)| (held.name, held.counts())).collect()
    }

    /// From now on a height is a step of time, once relays make the blocks: it may have many blocks, which come after
    /// what falls due in it, and votes are by lists of relays some places old. `false` takes that back.
    pub fn steps(&mut self, steps: bool) {
        self.steps = steps;
    }

    /// In the step `height`, ends the time of each name given up that no list of voters has any more (`lists`): it was
    /// a voter's in this step at the latest.
    pub fn unlisted(&mut self, height: u64, lists: impl Fn(&Name) -> bool, step: &mut Step) {
        let over = |(name, _, to): &(Name, u64, u64)| *to == LISTED && !lists(name);
        let gone: Vec<Entry> =
            self.held.iter().filter(|(_, held)| held.names.iter().any(over)).map(|(at, _)| *at).collect();
        for at in gone {
            self.change(at, step, |held, _| {
                held.names.iter_mut().filter(|name| over(name)).for_each(|(.., to)| *to = height + 1);
            });
        }
    }

    /// Of those, the ones registered since the block at `height` or before.
    #[must_use]
    pub fn counted(&self, height: u64) -> Vec<(Name, u64)> {
        let since = self.registered().into_iter().filter(|(_, held)| held.since <= height);
        since.map(|(_, held)| (held.name, held.counts())).collect()
    }

    /// Each relay registered now with the top of its chain of checks and its word's time, for [`Checks::take`].
    #[must_use]
    pub fn chains(&self) -> Vec<(Name, [u8; 32], u64)> {
        self.registered().into_iter().map(|(_, held)| (held.name, held.top.0, held.top.1)).collect()
    }

    /// The coins the entries hold together.
    #[must_use]
    pub fn total(&self) -> u64 {
        self.held.values().map(|bond| bond.value).sum() // each part of the supply
    }

    /// Whether `change`, a posting or a change of an entry, may go in the next block, at `height`, `bond` being the
    /// bond in force and `spends` whether its transaction spends a coin at an address. A posting needs the bond in
    /// force and a name no live entry has, and its owner's signature, which the caller checks (`Bond::signed`); a
    /// change needs an entry not yet returned and a coin spent at its owner's address. Both that name a relay need its
    /// word that this owner may (`tx::Claim`), fresh at `time`, the median of the last blocks'. A rename may name the entry's
    /// own relay with a word of another chain of checks: one that can report no longer under its last takes another. An
    /// entry that keeps `NAMES` names takes no other yet, and one cut for a wrong vote none unless it holds half the
    /// bond in force.
    pub fn admits(
        &self,
        change: &Bond,
        (bond, height, time): (u64, u64, u64),
        spends: impl Fn(&TAddr) -> bool,
    ) -> bool {
        let free = |claim: &tx::Claim| {
            let name = claim.name();
            // One a list of voters still has, or had in this step, is the bond's that gave it up, which answers for its
            // votes: two bonds that had one name in one step could not be told apart.
            let has = |held: &Held| {
                held.live() && held.name == name || held.names.iter().any(|(of, _, to)| *to > height && *of == name)
            };
            claim.fresh(time) && !self.held.values().any(has)
        };
        let owned = |at: &Entry| self.held.get(at).is_some_and(|held| !held.returning && spends(&held.owner));
        match change {
            Bond::Post { claim, .. } => {
                change.posts() >= bond && free(claim) && change.owner().is_some_and(|owner| claim.holds(&owner))
            }
            Bond::Leave(at) | Bond::Revoke(at) => owned(at),
            Bond::Rename(at, claim) => {
                let held = |held: &Held| {
                    let enough = held.cut.is_none() || held.value >= bond / 2;
                    claim.holds(&held.owner) && enough && held.had(height).count() < NAMES
                };
                // A word's time only rises: an older word would bring back a chain whose steps are already open. And who has
                // a chain of links takes no word without one.
                let linked = |held: &Held| claim.end.is_some() || held.links.is_none();
                let later = |held: &Held| claim.until > held.top.1 && linked(held);
                let anew = |held: &Held| held.live() && held.name == claim.name() && later(held);
                let free = free(claim) || claim.fresh(time) && self.held.get(at).is_some_and(anew);
                owned(at) && free && self.held.get(at).is_some_and(held)
            }
        }
    }

    /// Whether no two of a block's `txs` post or rename to one name: [`Bonds::admits`] judges each against the chain
    /// before the block, and cannot see the other.
    #[must_use]
    pub fn apart(txs: &[Tx]) -> bool {
        let mut names = BTreeSet::new();
        txs.iter().filter_map(|tx| tx.bond.as_ref()?.name()).all(|name| names.insert(name))
    }

    /// The pay a wrong of the relay `name` proved in block `height` takes back, whichever entries hold it.
    #[must_use]
    pub fn owed(&self, name: &Name, height: u64) -> u64 {
        self.held.values().map(|bond| bond.owed(name, height)).sum()
    }

    /// The entry that answers, in block `height`, for a vote of the relay `name` given when the last final block was at
    /// height `after`: the one that had the name then, if that is no more than a [`hold`] ago and it still
    /// holds something.
    #[must_use]
    pub fn answers(&self, name: &Name, after: u64, height: u64) -> Option<Entry> {
        let recent = (after < height || self.steps && after == height) && may(after, height);
        let of = |held: &Held| recent && held.value > 0 && held.was(name, after);
        self.held.iter().find(|(_, held)| of(held)).map(|(at, _)| *at)
    }

    /// Takes block `height` with its `txs`, each admitted, and its `wrongs`, each proved. [`Bonds::settle`] ends it.
    pub fn take(&mut self, height: u64, txs: &[Tx], wrongs: &[Wrong]) -> Step {
        self.within(height, txs, wrongs, |after| after)
    }

    /// [`Bonds::take`] where a height is a step of time: a vote names the final block it was given after by its number,
    /// and `of` gives that one's step.
    pub(crate) fn within(&mut self, height: u64, txs: &[Tx], wrongs: &[Wrong], of: impl Fn(u64) -> u64) -> Step {
        let mut step = Step::default();
        for tx in txs {
            self.posted(height, tx, &mut step);
        }
        for wrong in wrongs {
            match &wrong.proof {
                Proof::Notices(_) => self.unpaid(&wrong.name(), height, &mut step),
                Proof::Votes(votes) => {
                    let after = of(votes.after.0);
                    if let Some(at) = self.answers(&wrong.name(), after, height) {
                        self.cut(at, after, height, &mut step);
                    }
                }
            }
        }
        step
    }

    /// Takes the pay still held that the relay `name` earned.
    fn unpaid(&mut self, name: &Name, height: u64, step: &mut Step) {
        let of: Vec<Entry> =
            self.held.iter().filter(|(_, held)| held.owed(name, height) > 0).map(|(at, _)| *at).collect();
        for at in of {
            self.change(at, step, |held, taken| {
                let owed = held.owed(name, height).min(held.value);
                held.value -= owed;
                held.pays.retain(|(_, by, _)| by != name);
                *taken += owed;
            });
        }
    }

    /// Cuts the entry `at` in block `height` for a wrong vote given `after` a final block, and takes its name. It
    /// answers for its names no more, but none that a list of voters has or had in this step is another's yet. With it
    /// every entry cut for a vote within a [`hold`] is cut again by as much as the part of them all
    /// grew, so that the order their proofs come in changes nothing. That part is of the bonds registered at the first
    /// of those votes: one posted since would only make it smaller.
    fn cut(&mut self, at: Entry, after: u64, height: u64, step: &mut Step) {
        let steps = self.steps;
        self.change(at, step, |held, _| {
            held.cut = Some(Cut { at: after, held: held.value, taken: 0 });
            held.unnamed(height, steps);
            held.names.retain(|(.., to)| *to > height);
            held.names.iter_mut().for_each(|(_, from, to)| *from = *to);
            held.revoked = true;
        });
        let recent = |held: &Held| held.cut.filter(|cut| may(cut.at, height));
        let cuts: Vec<(Entry, Cut)> = self.held.iter().filter_map(|(at, held)| Some((*at, recent(held)?))).collect();
        let first = cuts.iter().map(|(_, cut)| cut.at).min().unwrap_or(after);
        let wrong: u128 = cuts.iter().map(|(_, cut)| u128::from(cut.held)).sum();
        let others = self.held.values().filter(|held| recent(held).is_none() && held.name_at(first).is_some());
        let all = wrong + others.map(|held| u128::from(held.value)).sum::<u128>();
        for (at, cut) in cuts {
            let part = (3 * wrong * u128::from(cut.held)).div_ceil(all.max(1)).min(u128::from(cut.held));
            let due = u64::try_from(part).unwrap_or(cut.held).max(cut.held.div_ceil(100));
            self.change(at, step, |held, taken| {
                let lost = held.lose(due.saturating_sub(cut.taken), height);
                held.cut = Some(Cut { taken: cut.taken + lost, ..cut });
                *taken += lost;
            });
        }
    }

    /// Ends block `height`, which [`Bonds::take`] began: the period's `pay` of each entry under the name that earned it
    /// ([`crate::relay_pay`]), and `bond`, the bond in force as the block comes, with `checks` after the block's
    /// reports, which judge the entries that end here.
    pub fn settle(&mut self, height: u64, pay: &[(Entry, Name, u64)], (bond, checks): (u64, &Checks), step: &mut Step) {
        for (at, name, amount) in pay {
            self.change(*at, step, |held, _| {
                held.pays.retain(|(came, ..)| came.saturating_add(hold(height)) > height);
                held.pays.push((height, *name, *amount));
                held.value = held.value.saturating_add(*amount);
            });
        }
        let ending: Vec<Entry> = self.ends.range((height, [0; 64])..(height + 1, [0; 64])).map(|(_, at)| *at).collect();
        for at in ending {
            self.ended(at, height, bond, checks, step);
        }
    }

    /// Takes a block off again, given what it changed. Only the latest [`Step`]'s fits.
    pub fn undo(&mut self, before: Vec<(Entry, Option<Held>)>) {
        for (at, held) in before {
            self.put(at, held);
        }
    }

    /// Takes `tx`'s posting or change in block `height`.
    fn posted(&mut self, height: u64, tx: &Tx, step: &mut Step) {
        let steps = self.steps;
        match &tx.bond {
            None => {}
            Some(post @ Bond::Post { claim, returns, .. }) => {
                let (posted, rhos) = (returns[0].value, (Bond::rho(tx, 0), Bond::rho(tx, 1)));
                let (Some(owner), (Some(first), Some(second))) = (post.owner(), rhos) else { return };
                let held = Held {
                    name: claim.name(),
                    owner,
                    end: height.saturating_add(term(height)).div_ceil(money::WEEK).saturating_mul(money::WEEK),
                    posted,
                    value: posted,
                    since: height,
                    top: (claim.top, claim.until),
                    leaving: false,
                    revoked: false,
                    returning: false,
                    pays: vec![],
                    names: vec![],
                    cut: None,
                    links: claim.end.as_deref().copied(),
                    returns: [
                        [first, returns[0].inner, returns[0].inner2],
                        [second, returns[1].inner, returns[1].inner2],
                    ],
                };
                let at = tx.id();
                step.before.push((at, self.put(at, Some(held))));
            }
            Some(Bond::Leave(at)) => self.change(*at, step, |held, _| held.leaving = true),
            Some(Bond::Revoke(at)) => self.change(*at, step, |held, _| {
                held.unnamed(height, steps);
                held.revoked = true;
            }),
            Some(Bond::Rename(at, claim)) => self.change(*at, step, |held, _| {
                // The same relay with a new chain of checks keeps its time registered.
                if held.name != claim.name() || held.revoked {
                    held.unnamed(height, steps);
                    held.since = height;
                }
                (held.name, held.revoked, held.top) = (claim.name(), false, (claim.top, claim.until));
                held.links = claim.end.as_deref().copied();
            }),
        }
    }

    /// The end of the entry `at`, which falls at `height`: renewed, or its next return minted. A relay that `JUDGED`
    /// reports of its last period or more judged, with no check passed, is not renewed; one that fewer judged is, and
    /// so is every one after a period in which no relay passed any. Where terms are short a renewal asks for no more
    /// than the bond was posted or last renewed with: the bond in force may rise from one period to the next.
    fn ended(&mut self, at: Entry, height: u64, bond: u64, checks: &Checks, step: &mut Step) {
        let (mut minted, steps) = (None, self.steps);
        self.change(at, step, |held, _| {
            let count = checks.tally(&held.name);
            let dead = count.judged >= JUDGED && count.passed == 0 && checks.any_passed();
            let least = if height < SHORT { bond } else { bond.min(held.posted) };
            if !held.returning && !held.leaving && !held.revoked && !dead && held.value >= least {
                (held.posted, held.end) = (held.value, held.end.saturating_add(term(height)));
                return;
            }
            // Its relay may have voted for a while after its first return, by an older list: the second waits as long.
            if steps && held.returning && held.answers(height, steps) {
                held.end = held.free(height);
                return;
            }
            let index = usize::from(held.returning);
            held.pays.retain(|(came, ..)| came.saturating_add(hold(height)) > height);
            held.unnamed(height, steps);
            let pay = held.pays.iter().map(|(.., amount)| amount).sum();
            let kept = if held.answers(height, steps) { held.value } else { pay };
            let value = if held.returning { held.value } else { held.value.saturating_sub(kept) };
            let [rho, inner, inner2] = held.returns[index];
            // Of coins alone: what a bond held was coins.
            let none = &note::Thing::NONE;
            let (cm, cm2) =
                (note::commitment(value, none, &rho, &inner), note::commitment2(value, none, &rho, &inner2));
            let pool = money::pool_at(height + 1);
            minted = Some(Return { entry: at, index: u8::from(held.returning), pool, value, cm, cm2 });
            (held.value, held.end) = (held.value - value, height.saturating_add(hold(height)));
            held.returning = true;
        });
        if minted.as_ref().is_some_and(|ret| ret.index == 1) {
            self.put(at, None);
        }
        step.minted.extend(minted.filter(|ret| ret.value > 0));
    }

    /// Changes the entry `at`, keeping in `step` what it was before the block and what was taken of it.
    fn change(&mut self, at: Entry, step: &mut Step, change: impl FnOnce(&mut Held, &mut u64)) {
        let Some(mut held) = self.held.get(&at).cloned() else { return };
        change(&mut held, &mut step.taken);
        let before = self.put(at, Some(held));
        if !step.before.iter().any(|(changed, _)| *changed == at) {
            step.before.push((at, before));
        }
    }

    /// Sets the entry `at`, or takes it out, with its places in both indexes. Returns what was there.
    fn put(&mut self, at: Entry, held: Option<Held>) -> Option<Held> {
        let before = self.held.remove(&at);
        if let Some(before) = &before {
            self.ends.remove(&(before.end, at));
        }
        if let Some(held) = held {
            self.ends.insert((held.end, at));
            self.held.insert(at, held);
        }
        before
    }

    /// The bonds as bytes, for a node or wallet to save.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut b = (self.held.len() as u64).to_le_bytes().to_vec();
        self.held.iter().for_each(|(at, held)| b.extend(written(at, held)));
        b
    }

    /// The bonds [`Bonds::encode`] wrote, taken from the front of `b`.
    #[must_use]
    pub fn decode(b: &mut &[u8]) -> Option<Bonds> {
        let mut bonds = Bonds::default();
        for _ in 0..u64::from_le_bytes(*take(b)?) {
            let (at, held) = read(b)?;
            bonds.put(at, Some(held));
        }
        Some(bonds)
    }
}

/// An entry as bytes, for a saved state or undo.
#[must_use]
pub fn written(at: &Entry, held: &Held) -> Vec<u8> {
    let linked = u8::from(held.links.is_some()) << 3;
    let flags = u8::from(held.leaving) | u8::from(held.revoked) << 1 | u8::from(held.returning) << 2 | linked;
    let mut b = [&at[..], &held.name, &held.owner, &[flags], &held.top.0].concat();
    for n in [held.top.1, held.end, held.posted, held.value, held.since, held.pays.len() as u64] {
        b.extend(n.to_le_bytes());
    }
    for (at, name, amount) in &held.pays {
        b.extend([&at.to_le_bytes()[..], name, &amount.to_le_bytes()].concat());
    }
    b.extend((held.names.len() as u64).to_le_bytes());
    for (name, from, to) in &held.names {
        b.extend([&name[..], &from.to_le_bytes(), &to.to_le_bytes()].concat());
    }
    b.push(u8::from(held.cut.is_some()));
    for n in held.cut.iter().flat_map(|cut| [cut.at, cut.held, cut.taken]) {
        b.extend(n.to_le_bytes());
    }
    held.returns.iter().flatten().chain(&held.links).for_each(|part| b.extend(part));
    b
}

/// The entry [`written`] wrote, from the front of `b`.
#[must_use]
pub fn read(b: &mut &[u8]) -> Option<(Entry, Held)> {
    let number = |b: &mut &[u8]| Some(u64::from_le_bytes(*take(b)?));
    let (at, name, owner, [flags]) = (*take(b)?, *take(b)?, *take(b)?, *take::<1>(b)?);
    let top = (*take(b)?, number(b)?);
    let (end, posted, value, since) = (number(b)?, number(b)?, number(b)?, number(b)?);
    let pays = (0..number(b)?).map(|_| Some((number(b)?, *take(b)?, number(b)?))).collect::<Option<_>>()?;
    let names = (0..number(b)?).map(|_| Some((*take(b)?, number(b)?, number(b)?))).collect::<Option<_>>()?;
    let cut = match take::<1>(b)? {
        [0] => None,
        _ => Some(Cut { at: number(b)?, held: number(b)?, taken: number(b)? }),
    };
    let mut sealed = || Some([*take(b)?, *take(b)?, *take(b)?]);
    let returns = [sealed()?, sealed()?];
    let [leaving, revoked, returning, linked] = [1, 2, 4, 8].map(|flag| flags & flag != 0);
    let links = if linked { Some(*take(b)?) } else { None };
    Some((
        at,
        Held {
            name,
            owner,
            end,
            posted,
            value,
            since,
            top,
            leaving,
            revoked,
            returning,
            pays,
            names,
            cut,
            links,
            returns,
        },
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checks::tests::{chains, report};
    use money::{HOLD, SHORT_HOLD, TERM, WEEK};
    use note::Note;
    use std::sync::LazyLock;
    use tx::{Claim, Minted};

    static OWNER: LazyLock<keys::Address> = LazyLock::new(|| keys::address(&[1; 32], 0));
    const BOND: u64 = 1_000;
    static OWNER_KEYS: LazyLock<keys::Spend> = LazyLock::new(|| keys::transparent(&[5; 32], 0));
    static OWN: LazyLock<TAddr> = LazyLock::new(|| keys::t_address(&OWNER_KEYS));

    fn bare(nf: u8) -> Tx {
        Tx {
            version: 1,
            anchor: [0; 64],
            not_before: 0,
            reveal: [0; 32],
            pool: 0,
            nullifiers: vec![[nf; 64]],
            outputs: vec![],
            moves: vec![],
            t_inputs: vec![],
            t_outputs: vec![],
            fee: 0,
            proof: vec![],
            bond: None,
            carried: vec![],
            calls: vec![],
            full: None,
            seals: vec![],
        }
    }

    /// The word of the relay of seed `name` that `OWN` may hold its bond.
    fn claim(name: u8) -> Claim {
        Claim::new(&keys::Identity::new([name; 32]), &OWN, 100, [1; 32])
    }

    fn name(seed: u8) -> Name {
        claim(seed).name()
    }

    /// A transaction that posts `value` for the relay of seed `name`, its first nullifier of `nf`.
    fn post(nf: u8, name: u8, value: u64) -> Tx {
        let mut tx = bare(nf);
        let returns = [0, 1].map(|index| {
            let note = Note {
                value,
                thing: note::Thing::NONE,
                rho: Bond::rho(&tx, index).unwrap(),
                memo: [0; note::MEMO],
                lock: None,
            };
            let (output, inner, inner2) = note::seal(&note, &OWNER, [index; 32]);
            Minted { value, inner, inner2, output }
        });
        tx.bond = Some(Bond::post(claim(name), &OWNER_KEYS, returns));
        tx
    }

    fn change(nf: u8, bond: Bond) -> Tx {
        Tx { bond: Some(bond), ..bare(nf) }
    }

    fn admits(bonds: &Bonds, tx: &Tx, bond: u64, spends: impl Fn(&TAddr) -> bool) -> bool {
        // Later than any name was given up in, but for those a list of voters has.
        bonds.admits(tx.bond.as_ref().unwrap(), (bond, LISTED - 1, 0), spends)
    }

    /// A block's wrongs take no signature here: those are for whoever judges the block.
    fn wrong(key: &[u8; keys::T_KEY], proof: Proof) -> Wrong {
        Wrong { key: Box::new(*key), proof }
    }

    /// The wrong by two notices of the relay of seed `name`.
    fn noticed(name: u8) -> Wrong {
        let said = || crate::wrong::Said {
            bond: [0; 64],
            place: [0; crate::wrong::PLACE],
            route: Box::new([0; crate::wrong::ROUTE]),
            time: 0,
            signature: Box::new([0; keys::T_SIGNATURE]),
        };
        wrong(keys::Identity::new([name; 32]).key(), Proof::Notices([said(), said()]))
    }

    /// The wrong by two votes given when the last final block was at height `after`.
    fn voted(key: &[u8; keys::T_KEY], after: u64) -> Wrong {
        let message = finality::Message { round: 0, said: finality::Said::Second(None) };
        let said = [(); 2].map(|()| (message, Box::new([0; keys::T_SIGNATURE])));
        wrong(key, Proof::Votes(crate::wrong::Votes { after: (after, [0; 64]), said }))
    }

    /// Takes a block and checks that its undo gives back what was, that what was saved opens the same, and that no coin
    /// is made or lost.
    fn step(bonds: &mut Bonds, height: u64, txs: &[Tx], wrongs: &[Wrong], pay: &[(Entry, Name, u64)]) -> Step {
        judged(bonds, height, txs, wrongs, pay, &Checks::default())
    }

    fn judged(
        bonds: &mut Bonds,
        height: u64,
        txs: &[Tx],
        wrongs: &[Wrong],
        pay: &[(Entry, Name, u64)],
        checks: &Checks,
    ) -> Step {
        let before = bonds.clone();
        let mut step = bonds.take(height, txs, wrongs);
        bonds.settle(height, pay, (BOND, checks), &mut step);
        let came =
            txs.iter().filter_map(|tx| Some(tx.bond.as_ref()?.posts())).chain(pay.iter().map(|(.., paid)| *paid));
        let gone = step.minted.iter().map(|ret| ret.value).chain([step.taken]);
        assert_eq!(before.total() + came.sum::<u64>(), bonds.total() + gone.sum::<u64>(), "block {height}");
        for held in bonds.held.values() {
            assert!(held.pays.iter().map(|(.., pay)| pay).sum::<u64>() <= held.value, "pay it does not hold");
        }
        let (mut undone, after) = (bonds.clone(), bonds.encode());
        undone.undo(step.before.clone());
        assert!(undone == before, "block {height} undone");
        assert_eq!(Bonds::decode(&mut &after[..]).as_ref(), Some(&*bonds), "block {height} saved");
        step
    }

    /// Whether both commitments of `ret` are of its value, under what `posting` sealed.
    fn opens(ret: &Return, posting: &Tx) -> bool {
        let Some(Bond::Post { returns, .. }) = &posting.bond else { return false };
        let (rho, sealed) = (Bond::rho(posting, ret.index).unwrap(), &returns[usize::from(ret.index)]);
        let none = &note::Thing::NONE;
        ret.cm == note::commitment(ret.value, none, &rho, &sealed.inner)
            && ret.cm2 == note::commitment2(ret.value, none, &rho, &sealed.inner2)
    }

    #[test]
    fn a_bond_renews_then_leaves_in_two_returns_that_hold_its_bond_and_all_its_pay() {
        let (mut bonds, posting) = (Bonds::default(), post(1, 7, BOND));
        let at = posting.id();
        step(&mut bonds, 3, std::slice::from_ref(&posting), &[], &[]);
        assert_eq!(bonds.total(), BOND);
        let end = bonds.get(&at).unwrap().end;
        assert!(end.is_multiple_of(WEEK) && (3 + TERM..3 + TERM + WEEK).contains(&end));
        let name = name(7);
        // Pay joins it, and counts for nothing until it renews.
        step(&mut bonds, WEEK, &[], &[], &[(at, name, 10)]);
        assert_eq!((bonds.total(), bonds.counts()), (BOND + 10, vec![(name, BOND)]));
        assert!(step(&mut bonds, end, &[], &[], &[(at, name, 20)]).minted.is_empty(), "renewed, not judged");
        assert_eq!(bonds.counts(), [(name, BOND + 30)], "what it holds, the period's pay with it");
        let last = end + TERM;
        step(&mut bonds, end + 1, &[change(3, Bond::Leave(at))], &[], &[]);
        // The first return: less the pay of the last 13 periods.
        step(&mut bonds, last - WEEK, &[], &[], &[(at, name, 30)]);
        let first = step(&mut bonds, last, &[], &[], &[(at, name, 40)]);
        assert_eq!((first.minted.len(), first.minted[0].value, first.minted[0].index), (1, BOND + 30, 0));
        assert_eq!(first.minted[0].pool, money::pool_at(last + 1), "it enters the next block");
        assert!(opens(&first.minted[0], &posting), "its posting's seal opens it at its new value");
        assert!(bonds.registered().is_empty() && bonds.total() == 70);
        assert!(admits(&bonds, &post(9, 7, BOND), BOND, |_| false), "its name is free");
        assert!(!admits(&bonds, &change(9, Bond::Revoke(at)), BOND, |_| true), "and it takes no change");
        let second = step(&mut bonds, last + HOLD, &[], &[], &[]);
        assert_eq!((second.minted.len(), second.minted[0].value, second.minted[0].index), (1, 70, 1));
        assert!(opens(&second.minted[0], &posting));
        assert_eq!(bonds, Bonds::default(), "nothing is left");
    }

    #[test]
    fn a_wrong_takes_the_pay_of_the_last_13_periods_by_the_name_that_earned_it() {
        let (mut bonds, posting) = (Bonds::default(), post(1, 7, BOND));
        let (at, old, new) = (posting.id(), name(7), name(8));
        step(&mut bonds, 1, &[posting], &[], &[]);
        step(&mut bonds, WEEK, &[], &[], &[(at, old, 10)]);
        step(&mut bonds, 2 * WEEK, &[], &[], &[(at, old, 20)]);
        step(&mut bonds, 2 * WEEK + 1, &[change(2, Bond::Rename(at, claim(8)))], &[], &[]);
        assert_eq!(bonds.get(&at).unwrap().since, 2 * WEEK + 1, "a rename starts it again");
        step(&mut bonds, 3 * WEEK, &[], &[], &[(at, new, 40)]);
        assert_eq!((bonds.owed(&old, WEEK + HOLD - 1), bonds.owed(&old, WEEK + HOLD)), (30, 20), "a quarter each");
        // Between the returns.
        let end = bonds.get(&at).unwrap().end;
        step(&mut bonds, end - 2 * WEEK, &[change(3, Bond::Revoke(at))], &[], &[(at, old, 50), (at, new, 60)]);
        assert_eq!(bonds.registered().len(), 0);
        let first = step(&mut bonds, end, &[], &[], &[]);
        assert_eq!((first.minted[0].value, bonds.total()), (BOND + 70, 110));
        step(&mut bonds, end + 2, &[], &[noticed(7)], &[]);
        assert_eq!((bonds.total(), bonds.owed(&old, end + 2), bonds.owed(&new, end + 2)), (60, 0, 60));
        step(&mut bonds, end + 3, &[], &[noticed(8)], &[]);
        let second = step(&mut bonds, end + HOLD, &[], &[], &[]);
        assert!(second.minted.is_empty() && bonds == Bonds::default(), "nothing is left to return");
    }

    #[test]
    fn a_posting_needs_the_bond_and_a_free_name_and_a_change_its_owners_coin() {
        let (mut bonds, posting) = (Bonds::default(), post(1, 7, BOND));
        let at = posting.id();
        assert!(admits(&bonds, &posting, BOND, |_| false) && !admits(&bonds, &posting, BOND + 1, |_| false));
        let late = |time| bonds.admits(posting.bond.as_ref().unwrap(), (BOND, 0, time), |_| false);
        assert!(late(100) && !late(101), "a relay's word ends at its time");
        let thief = keys::transparent(&[6; 32], 0);
        let mut stolen = post(1, 7, BOND);
        if let Some(Bond::Post { key, other, .. }) = &mut stolen.bond {
            (**key, *other) = (*thief.ml_dsa.verification_key.as_ref(), keys::t_other(&thief));
        }
        assert!(!admits(&bonds, &stolen, BOND, |_| true), "the relay named another owner");
        step(&mut bonds, 1, &[posting], &[], &[]);
        let (owner, other) = (|t_addr: &TAddr| *t_addr == *OWN, |t_addr: &TAddr| *t_addr == [6; keys::T_ADDR]);
        assert!(!admits(&bonds, &post(2, 7, BOND), BOND, owner), "a live entry has the name");
        for bond in [Bond::Leave(at), Bond::Revoke(at), Bond::Rename(at, claim(8))] {
            let tx = change(3, bond);
            assert!(admits(&bonds, &tx, BOND, owner) && !admits(&bonds, &tx, BOND, other));
        }
        assert!(!admits(&bonds, &change(3, Bond::Leave([9; 64])), BOND, owner), "no such entry");
        assert!(!admits(&bonds, &change(3, Bond::Rename(at, claim(7))), BOND, owner), "its own name is not free");
        let word = Claim::new(&keys::Identity::new([8; 32]), &[6; keys::T_ADDR], 100, [1; 32]);
        assert!(!admits(&bonds, &change(3, Bond::Rename(at, word)), BOND, owner), "the new relay named another owner");
        assert!(!Bonds::apart(&[post(4, 8, BOND), change(5, Bond::Rename(at, claim(8)))]), "two to one name");
        // Revoked, its name is free, and a rename registers it again.
        step(&mut bonds, 2, &[change(6, Bond::Revoke(at))], &[], &[]);
        assert!(bonds.registered().is_empty() && admits(&bonds, &post(2, 7, BOND), BOND, owner));
        step(&mut bonds, 3, &[change(7, Bond::Rename(at, claim(7)))], &[], &[]);
        assert_eq!((bonds.registered().len(), bonds.get(&at).unwrap().since), (1, 3));
    }

    #[test]
    fn a_name_is_registered_since_its_posting_or_rename_and_a_renewal_keeps_it() {
        let (mut bonds, posting) = (Bonds::default(), post(1, 7, BOND));
        let at = posting.id();
        let since = |bonds: &Bonds| bonds.registered().iter().map(|(_, held)| held.since).collect::<Vec<_>>();
        step(&mut bonds, 2, &[posting], &[], &[]);
        let end = bonds.get(&at).unwrap().end;
        step(&mut bonds, end, &[], &[], &[]);
        assert_eq!((since(&bonds), bonds.get(&at).unwrap().end), (vec![2], end + TERM), "kept through a renewal");
        step(&mut bonds, end + 1, &[change(2, Bond::Rename(at, claim(8)))], &[], &[]);
        assert_eq!(since(&bonds), [end + 1]);
        // Off and on again under its own name, in one block too.
        let changes = [change(3, Bond::Revoke(at)), change(4, Bond::Rename(at, claim(8)))];
        step(&mut bonds, end + 2, &changes, &[], &[]);
        assert_eq!(since(&bonds), [end + 2]);
        step(&mut bonds, end + 3, &[change(5, Bond::Leave(at))], &[], &[]);
        step(&mut bonds, end + TERM, &[], &[], &[]);
        assert_eq!(since(&bonds), [0; 0]);
        step(&mut bonds, end + TERM + 1, &[post(6, 8, BOND)], &[], &[]);
        assert_eq!(since(&bonds), [end + TERM + 1], "posted again, it starts again");
    }

    #[test]
    fn a_relay_renamed_in_a_periods_last_block_is_paid_once_under_the_name_that_earned_it() {
        let (mut bonds, posting) = (Bonds::default(), post(1, 7, money::BOND));
        // Each of the two checks the other, and one that reported nothing would earn nothing.
        let both = [keys::Identity::new([1; 32]), keys::Identity::new([2; 32])];
        let names = [name(1), name(2)];
        let (at, old, new, last) = (posting.id(), names[0], name(8), 2 * WEEK);
        step(&mut bonds, WEEK, &[posting, change(9, Bond::Rename(at, claim(1)))], &[], &[]);
        let (mut checks, field, mut held) = (Checks::default(), chains(&[&both[0], &both[1]]), vec![]);
        for height in WEEK + 1..=last {
            checks.turn(height, &[0; 64], &field);
            checks.hold(height, &bonds.counts());
            if height.is_multiple_of(money::STRETCH) {
                held.drain(..).for_each(|made| _ = checks.count(height, &made));
                held = both.iter().map(|by| report(&checks, by, height / money::STRETCH, true)).collect();
            }
        }
        // The block's pay is of the relays registered as it comes.
        let counted = crate::counted(&bonds, &checks);
        let (pay, _) = crate::relay_pay(last, 1_000 * money::COIN, money::BOND, &counted, &checks);
        assert!(
            matches!(pay[..], [(paid, name, value)] if paid == at && name == old && value > 0),
            "{pay:?} {counted:?}"
        );
        step(&mut bonds, last, &[change(2, Bond::Rename(at, claim(8)))], &[], &pay);
        assert_eq!((bonds.counts(), bonds.total()), (vec![(new, money::BOND)], money::BOND + pay[0].2));
        assert_eq!((bonds.owed(&old, last + 1), bonds.owed(&new, last + 1)), (pay[0].2, 0));
        step(&mut bonds, last + 1, &[], &[noticed(1)], &[]);
        assert_eq!(bonds.total(), money::BOND, "a wrong of the old name takes it");
    }

    /// The key of a relay that signs nothing here.
    fn key(relay: u16) -> [u8; keys::T_KEY] {
        std::array::from_fn(|at| relay.to_le_bytes().get(at).copied().unwrap_or(0))
    }

    /// Puts in a bond of `value` that relay has had since block `since`, and gives its entry.
    fn stands(bonds: &mut Bonds, relay: u16, value: u64, since: u64) -> Entry {
        let at = std::array::from_fn(|at| relay.to_be_bytes().get(at).copied().unwrap_or(1));
        let held = Held {
            name: keys::node_name(&key(relay)),
            owner: *OWN,
            links: None,
            end: u64::MAX,
            posted: value,
            value,
            since,
            top: ([0; 32], 0),
            leaving: false,
            revoked: false,
            returning: false,
            pays: vec![],
            names: vec![],
            cut: None,
            returns: [[[0; 64]; 3]; 2],
        };
        bonds.put(at, Some(held));
        at
    }

    #[test]
    fn a_lone_wrong_vote_costs_a_hundredth_and_a_third_together_lose_all_in_any_order() {
        // So many of so many relays, and what each loses of 10,000.
        for (wrongs, relays, each) in
            [(1, 400, 100), (1, 100, 300), (2, 400, 150), (10, 100, 3_000), (33, 100, 9_900), (34, 100, 10_000)]
        {
            let mut all = Bonds::default();
            let entries: Vec<Entry> = (0..relays).map(|relay| stands(&mut all, relay, 10_000, 1)).collect();
            // Each for a decision of its own, the later relay's the later or the other way round.
            let of = |relay: u16| voted(&key(relay), 100 + u64::from(relay) * 7 % 50);
            let forth: Vec<Wrong> = (0..wrongs).map(of).collect();
            let back: Vec<Wrong> = (0..wrongs).rev().map(of).collect();
            for (order, at_once) in [(&forth, 1), (&back, 1), (&forth, 4), (&back, 3)] {
                let mut bonds = all.clone();
                let taken: u64 = (200..)
                    .zip(order.chunks(at_once))
                    .map(|(height, wrongs)| step(&mut bonds, height, &[], wrongs, &[]).taken)
                    .sum();
                assert_eq!(taken, each * u64::from(wrongs), "{wrongs} of {relays}");
                for (relay, at) in (0..relays).zip(&entries) {
                    let (held, wronged) = (bonds.get(at).unwrap(), relay < wrongs);
                    let left = if wronged { 10_000 - each } else { 10_000 };
                    assert_eq!((held.value, held.cut.is_some(), held.live()), (left, wronged, !wronged));
                }
                assert_eq!(bonds.registered().len(), usize::from(relays - wrongs));
                let again = step(&mut bonds, 300, &[], &forth[..1], &[]);
                assert!(again.taken == 0 && again.before.is_empty(), "one wrong is cut once");
            }
        }
    }

    #[test]
    fn a_cut_counts_the_bonds_there_were_and_the_wrongs_of_the_last_13_periods() {
        let mut bonds = Bonds::default();
        let first = stands(&mut bonds, 0, 10_000, 1);
        (1..100).for_each(|relay| _ = stands(&mut bonds, relay, 10_000, 1));
        // Whoever did wrong bonds a thousand more: its cut is no smaller for it.
        (100..1_100).for_each(|relay| _ = stands(&mut bonds, relay, 10_000, 151));
        assert_eq!(step(&mut bonds, 200, &[], &[voted(&key(0), 150)], &[]).taken, 300);
        // Another's wrong within the time is counted with it, and one later is not.
        let mut later = bonds.clone();
        assert_eq!(step(&mut bonds, 150 + HOLD, &[], &[voted(&key(1), 149 + HOLD)], &[]).taken, 300 + 600);
        assert_eq!(bonds.get(&first).unwrap().cut, Some(Cut { at: 150, held: 10_000, taken: 600 }));
        assert_eq!(step(&mut later, 151 + HOLD, &[], &[voted(&key(1), 150 + HOLD)], &[]).taken, 100, "of 1,099");
        assert_eq!(later.get(&first).unwrap().value, 9_700);
    }

    #[test]
    fn a_wrong_vote_is_answered_by_the_bond_that_had_the_name_then() {
        let (mut bonds, posting, next) = (Bonds::default(), post(1, 7, BOND), post(2, 7, BOND));
        let (at, old, new) = (posting.id(), name(7), name(8));
        step(&mut bonds, 10, &[posting], &[], &[]);
        step(&mut bonds, 20, &[change(3, Bond::Rename(at, claim(8)))], &[], &[]);
        step(&mut bonds, 30, std::slice::from_ref(&next), &[], &[]);
        let answers = |bonds: &Bonds, name, after| bonds.answers(name, after, 40);
        for (name, after, bond) in [
            (&old, 9, None),
            (&old, 10, Some(at)),
            (&old, 19, Some(at)),
            (&old, 20, None),
            (&old, 29, None),
            (&old, 30, Some(next.id())),
            (&new, 19, None),
            (&new, 20, Some(at)),
            (&new, 39, Some(at)),
            (&new, 40, None),
        ] {
            assert_eq!(answers(&bonds, name, after), bond, "{after}");
        }
        assert!(bonds.answers(&old, 19, 19 + HOLD) == Some(at) && bonds.answers(&old, 19, 20 + HOLD).is_none());
        // Revoked it answers still, for what it was and no more.
        step(&mut bonds, 40, &[change(4, Bond::Revoke(at))], &[], &[]);
        assert!(bonds.answers(&new, 39, 50) == Some(at) && bonds.answers(&new, 40, 50).is_none());
        // In the block that renames it too. Whoever has the name now loses nothing.
        let mut renamed = bonds.clone();
        let identity = *keys::Identity::new([7; 32]).key();
        let changes = [change(5, Bond::Rename(at, claim(9)))];
        assert_eq!(step(&mut renamed, 50, &changes, &[voted(&identity, 15)], &[]).taken, BOND, "all there was then");
        let (cut, other) = (renamed.get(&at).unwrap(), renamed.get(&next.id()).unwrap());
        assert!(cut.names.is_empty() && !cut.live() && other.live() && other.value == BOND);
        assert!(renamed.answers(&new, 39, 60).is_none(), "nothing is left to take");
    }

    #[test]
    fn a_bond_that_holds_nothing_answers_no_more() {
        // Before relays vote, a bond that ends goes back at once but for the pay still held. With none it holds
        // nothing, and the name is one it had within the hold all the same.
        let (mut bonds, posting) = (Bonds::default(), post(1, 7, BOND));
        let at = posting.id();
        step(&mut bonds, 1, &[posting], &[], &[]);
        let end = bonds.get(&at).unwrap().end;
        let (revoked, before) = (end - 2 * WEEK, end - 2 * WEEK - 1);
        step(&mut bonds, revoked, &[change(2, Bond::Revoke(at))], &[], &[]);
        assert_eq!(bonds.answers(&name(7), before, end - 1), Some(at));
        step(&mut bonds, end, &[], &[], &[]);
        assert_eq!(bonds.get(&at).map(|held| held.value), Some(0));
        assert!(bonds.answers(&name(7), before, end + 1).is_none());
    }

    /// Takes a step and one block in it, as once relays make the blocks, a vote naming a tenth block of each step.
    fn turned(bonds: &mut Bonds, height: u64, txs: &[Tx], wrongs: &[Wrong]) -> Step {
        let before = bonds.clone();
        let mut step = bonds.take(height, &[], &[]);
        bonds.settle(height, &[], (BOND, &Checks::default()), &mut step);
        let block = bonds.within(height, txs, wrongs, |number| number / 10);
        let mut undone = bonds.clone();
        undone.undo(block.before);
        undone.undo(step.before);
        assert!(undone == before, "step {height} undone");
        Step { before: vec![], minted: step.minted, taken: block.taken }
    }

    #[test]
    fn a_name_given_up_is_answered_for_until_no_list_of_voters_has_it() {
        let (mut bonds, posting, revoke) = (Bonds::default(), post(1, 7, BOND), |at| change(2, Bond::Revoke(at)));
        let (at, again, any) = (posting.id(), post(9, 7, BOND), |_: &TAddr| true);
        bonds.steps(true);
        turned(&mut bonds, 5, &[posting], &[]);
        assert_eq!(bonds.answers(&name(7), 5, 5), Some(at), "a vote of a block in this step before");
        turned(&mut bonds, 9, &[revoke(at)], &[]);
        let mut step = Step::default();
        bonds.unlisted(20, |_| true, &mut step);
        assert!(step.before.is_empty() && bonds.registered().is_empty());
        assert_eq!(bonds.answers(&name(7), 30, 30), Some(at), "it votes on by the lists");
        assert!(!admits(&bonds, &again, BOND, any), "so its name is no other's");
        let before = bonds.clone();
        bonds.unlisted(20, |_| false, &mut step);
        let mut undone = bonds.clone();
        undone.undo(step.before);
        assert!(undone == before && admits(&bonds, &again, BOND, any));
        let free = |height| bonds.admits(again.bond.as_ref().unwrap(), (BOND, height, 0), any);
        assert!(!free(20) && free(21), "in the step it is given up two bonds would have it");
        let last = 20 + HOLD;
        assert_eq!(bonds.answers(&name(7), 20, last), Some(at));
        assert!(bonds.answers(&name(7), 20, last + 1).is_none() && bonds.answers(&name(7), 21, last).is_none());
        let identity = *keys::Identity::new([7; 32]).key();
        assert_eq!(turned(&mut bonds.clone(), last, &[], &[voted(&identity, 209)]).taken, BOND);
        assert_eq!(turned(&mut bonds, last, &[], &[voted(&identity, 210)]).taken, 0, "a block of the step after");
    }

    #[test]
    fn no_name_of_a_bond_that_was_cut_is_another_s_while_a_list_of_voters_has_it() {
        let (mut bonds, posting) = (Bonds::default(), post(1, 7, BOND));
        let (at, identity) = (posting.id(), *keys::Identity::new([8; 32]).key());
        bonds.steps(true);
        turned(&mut bonds, 5, &[posting], &[]);
        turned(&mut bonds, 6, &[change(2, Bond::Rename(at, claim(8)))], &[]);
        assert_eq!(turned(&mut bonds, 9, &[], &[voted(&identity, 80)]).taken, BOND);
        let free = |bonds: &Bonds, height| {
            let posts = [7, 8].map(|seed| post(9, seed, BOND).bond.unwrap());
            posts.map(|post| bonds.admits(&post, (BOND, height, 0), |_| true))
        };
        assert_eq!((free(&bonds, 9), free(&bonds, 15)), ([false; 2], [false; 2]), "the one it gave up before too");
        assert!([7, 8].iter().all(|seed| bonds.answers(&name(*seed), 5, 9).is_none()), "it answered for both");
        assert_eq!(turned(&mut bonds, 9, &[], &[voted(&identity, 80)]).taken, 0);
        bonds.unlisted(20, |listed| *listed == name(8), &mut Step::default());
        assert_eq!((free(&bonds, 20), free(&bonds, 21)), ([false; 2], [true, false]));
    }

    #[test]
    fn a_bond_s_second_return_waits_for_the_lists_and_then_for_the_window() {
        let (mut bonds, posting) = (Bonds::default(), post(1, 7, BOND));
        let at = posting.id();
        bonds.steps(true);
        turned(&mut bonds, 5, &[posting], &[]);
        turned(&mut bonds, 6, &[change(2, Bond::Leave(at))], &[]);
        let end = bonds.get(&at).unwrap().end;
        assert!(turned(&mut bonds, end, &[], &[]).minted.is_empty(), "all of it still answers");
        let late = end + HOLD;
        for height in [late, late + 1] {
            assert!(turned(&mut bonds, height, &[], &[]).minted.is_empty(), "a list has it still");
        }
        bonds.unlisted(late + 1, |_| false, &mut Step::default());
        turned(&mut bonds, late + 2, &[], &[]);
        assert_eq!(bonds.answers(&name(7), late + 1, late + 1 + HOLD), Some(at));
        let last = turned(&mut bonds, late + 2 + HOLD, &[], &[]).minted;
        assert_eq!((last.len(), last[0].value, last[0].index, bonds.total()), (1, BOND, 1, 0));
    }

    #[test]
    fn a_cut_takes_the_pay_first_and_a_new_name_needs_half_the_bond_in_force() {
        let (mut bonds, posting) = (Bonds::default(), post(1, 7, BOND));
        let (at, identity) = (posting.id(), *keys::Identity::new([7; 32]).key());
        step(&mut bonds, 1, &[posting], &[], &[]);
        step(&mut bonds, WEEK, &[], &[], &[(at, name(7), 30)]);
        step(&mut bonds, 2 * WEEK, &[], &[], &[(at, name(7), 20)]);
        (0..99).for_each(|relay| _ = stands(&mut bonds, relay, BOND + 50, 1));
        // Three hundredths of 1,050, rounded up.
        assert_eq!(step(&mut bonds, 2 * WEEK + 9, &[], &[voted(&identity, 2 * WEEK)], &[]).taken, 32);
        let held = bonds.get(&at).unwrap();
        assert_eq!((held.value, &held.pays[..]), (BOND + 18, &[(2 * WEEK, name(7), 18)][..]));
        let owner = |t_addr: &TAddr| *t_addr == *OWN;
        let again = change(3, Bond::Rename(at, claim(7)));
        assert!(admits(&bonds, &again, 2 * (BOND + 18), owner) && !admits(&bonds, &again, 2 * (BOND + 19), owner));
        // Both kinds of wrong in one block: what each takes is there to take.
        step(&mut bonds, 2 * WEEK + 10, &[again], &[], &[]);
        let both = [noticed(7), voted(&identity, 2 * WEEK + 10)];
        let taken = step(&mut bonds, 2 * WEEK + 11, &[], &both, &[]).taken;
        assert_eq!((taken, bonds.get(&at).unwrap().value), (18 + 29, BOND - 29));
    }

    /// The first decision is named by a block below the height votes begin at: a bond that ends after that block may have
    /// voted in it, and one that ended in it has not.
    #[test]
    fn a_bond_that_ends_after_the_block_that_names_the_first_decision_is_kept() {
        for (end, kept) in [(FIRST, false), (FIRST + 1, true)] {
            let mut bonds = Bonds::default();
            let at = stands(&mut bonds, 0, BOND, 1);
            let mut held = bonds.get(&at).unwrap().clone();
            (held.end, held.leaving) = (end, true);
            bonds.put(at, Some(held));
            let first = step(&mut bonds, end, &[], &[], &[]).minted;
            let last = step(&mut bonds, end + HOLD, &[], &[], &[]).minted;
            let values = |minted: &[Return]| minted.iter().map(|ret| ret.value).collect::<Vec<_>>();
            let whole = (vec![BOND], vec![]);
            assert_eq!((values(&first), values(&last)), if kept { (whole.1, whole.0) } else { whole }, "{end}");
        }
    }

    #[test]
    fn a_bond_that_voted_stays_whole_until_no_wrong_vote_of_it_can_be_shown() {
        let begin = FIRST.next_multiple_of(WEEK);
        let (posting, other, gone) = (post(1, 7, BOND), post(2, 8, BOND), post(3, 9, BOND));
        let (at, second, third) = (posting.id(), other.id(), gone.id());
        let mut bonds = Bonds::default();
        step(&mut bonds, begin + 1, &[posting, other, gone], &[], &[]);
        let end = bonds.get(&at).unwrap().end;
        let leave = [change(3, Bond::Leave(at)), change(4, Bond::Leave(second)), change(5, Bond::Revoke(third))];
        step(&mut bonds, begin + 2, &leave, &[], &[]);
        step(&mut bonds, end - WEEK, &[], &[], &[(at, name(7), 40)]);
        // One that has had no name for 13 periods goes as before.
        let ended = step(&mut bonds, end, &[], &[], &[]);
        assert!(matches!(&ended.minted[..], [one] if one.entry == third && one.value == BOND && one.index == 0));
        assert_eq!((bonds.registered().len(), bonds.total()), (0, 2 * BOND + 40));
        // A wrong vote of its last block, shown on the last day it can be.
        let identity = *keys::Identity::new([8; 32]).key();
        assert_eq!(bonds.answers(&name(8), end - 1, end - 1 + HOLD), Some(second));
        let mut fair = bonds.clone();
        let taken = step(&mut bonds, end - 1 + HOLD, &[], &[voted(&identity, end - 1)], &[]).taken;
        assert_eq!(taken, BOND);
        for (bonds, all) in [(&mut bonds, vec![BOND + 40]), (&mut fair, vec![BOND, BOND + 40])] {
            let last = step(bonds, end + HOLD, &[], &[], &[]);
            let mut values: Vec<u64> = last.minted.iter().map(|ret| ret.value).collect();
            values.sort_unstable();
            assert!(values == all && last.minted.iter().all(|ret| ret.index == 1), "{values:?}");
            assert_eq!(*bonds, Bonds::default(), "nothing is left");
        }
        // One cut stays too: its cut may grow with the next.
        let mut few = Bonds::default();
        let own = stands(&mut few, 0, BOND, 1);
        (1..100).for_each(|relay| _ = stands(&mut few, relay, BOND, 1));
        let mut held = few.get(&own).unwrap().clone();
        held.end = 5 * WEEK;
        few.put(own, Some(held));
        step(&mut few, 5 * WEEK - 1, &[], &[voted(&key(0), 5 * WEEK - 2)], &[]);
        assert!(step(&mut few, 5 * WEEK, &[], &[], &[]).minted.is_empty() && few.get(&own).unwrap().returning);
        assert_eq!(step(&mut few, 5 * WEEK + 1, &[], &[voted(&key(1), 5 * WEEK)], &[]).taken, 30 + 60);
        assert_eq!(step(&mut few, 5 * WEEK + HOLD, &[], &[], &[]).minted[0].value, BOND - 60);
    }

    #[test]
    fn a_bond_keeps_eight_names_and_takes_the_next_once_one_is_old() {
        let (mut bonds, posting) = (Bonds::default(), post(1, 100, BOND));
        let at = posting.id();
        step(&mut bonds, 1, &[posting], &[], &[]);
        let rename = |seed: u8| change(seed, Bond::Rename(at, claim(seed)));
        let admitted = |bonds: &Bonds, seed: u8, height| {
            bonds.admits(rename(seed).bond.as_ref().unwrap(), (BOND, height, 0), |_| true)
        };
        for height in 2..10_u8 {
            assert!(admitted(&bonds, height, u64::from(height)));
            // One it had for no block is none.
            step(&mut bonds, height.into(), &[rename(height + 100), rename(height)], &[], &[]);
        }
        assert_eq!(bonds.get(&at).unwrap().names.len(), NAMES);
        assert!(!admitted(&bonds, 50, 10) && !admitted(&bonds, 50, 1 + HOLD) && admitted(&bonds, 50, 2 + HOLD));
        step(&mut bonds, 10, &[change(60, Bond::Revoke(at))], &[], &[]);
        assert_eq!(bonds.answers(&name(9), 9, 11), Some(at), "a revocation is never refused, and answered for");
        step(&mut bonds, 2 + HOLD, &[rename(50)], &[], &[]);
        assert_eq!(bonds.get(&at).unwrap().names.len(), NAMES, "the oldest is dropped");
    }

    #[test]
    fn a_relay_takes_a_new_chain_by_a_later_word_of_its_own_and_never_an_older_one() {
        let (mut bonds, posting) = (Bonds::default(), post(1, 7, BOND));
        let (at, owner) = (posting.id(), |t_addr: &TAddr| *t_addr == *OWN);
        step(&mut bonds, 1, &[posting], &[], &[]);
        let word = |until| Claim::new(&keys::Identity::new([7; 32]), &OWN, until, [1; 32]);
        let rename = |nf, until| change(nf, Bond::Rename(at, word(until)));
        step(&mut bonds, 2, &[rename(2, 200)], &[], &[]);
        assert_eq!((bonds.held[&at].top, bonds.held[&at].since), ((word(200).top, 200), 1), "its time kept");
        assert!(!admits(&bonds, &rename(3, 100), BOND, owner), "the word before, its chain open");
        assert!(!admits(&bonds, &rename(3, 200), BOND, owner) && admits(&bonds, &rename(3, 300), BOND, owner));
    }

    /// How many reports judged the relay, of so many stretches, whether it passed, and whether the other one did.
    #[test]
    fn a_relay_judged_with_no_check_passed_is_returned_if_another_passed_one() {
        let (few, enough) = (JUDGED - 1, JUDGED);
        for (reports, own, other, returned) in [
            (enough, false, true, true),
            (few, false, true, false),
            (enough, false, false, false),
            (enough, true, false, false),
            (0, false, true, false),
        ] {
            let (mut bonds, posting) = (Bonds::default(), post(1, 7, BOND));
            step(&mut bonds, 1, &[posting], &[], &[]);
            let end = bonds.registered()[0].1.end;
            let (relay, by) = (keys::Identity::new([7; 32]), keys::Identity::new([2; 32]));
            let (mut checks, field) = (Checks::default(), chains(&[&relay, &by]));
            for stretch in 1..=JUDGED {
                checks.turn(stretch * money::STRETCH, &[0; 64], &field);
                let of_relay = (stretch <= reports).then(|| report(&checks, &by, stretch, own));
                let made = [of_relay, Some(report(&checks, &relay, stretch, other))];
                checks.turn((stretch + 1) * money::STRETCH, &[0; 64], &field);
                assert!(made.iter().flatten().all(|made| checks.count((stretch + 1) * money::STRETCH, made)));
            }
            checks.turn((JUDGED + 2) * money::STRETCH, &[0; 64], &field);
            assert_eq!(checks.tally(&name(7)).judged, reports);
            let ended = judged(&mut bonds, end, &[], &[], &[], &checks);
            assert_eq!(!ended.minted.is_empty(), returned, "{reports} reports, own {own}, the other's {other}");
        }
    }

    #[test]
    fn once_terms_are_short_a_bond_is_renewed_each_period_for_what_it_was_posted_for() {
        let posted = |height, value| {
            let (mut bonds, posting) = (Bonds::default(), post(1, 7, value));
            step(&mut bonds, height, std::slice::from_ref(&posting), &[], &[]);
            let end = bonds.get(&posting.id()).unwrap().end;
            (bonds, posting.id(), end)
        };
        // Under the bond in force (`BOND`) at its end: returned as long as terms are long, and renewed after.
        let (mut bonds, _, end) = posted(1, BOND - 1);
        assert_eq!(step(&mut bonds, end, &[], &[], &[]).minted.len(), 1);
        for (height, term) in [(SHORT - 1, TERM), (SHORT, WEEK)] {
            let (mut bonds, at, end) = posted(height, BOND - 1);
            assert!(end.is_multiple_of(WEEK) && (height + term..height + term + WEEK).contains(&end));
            for end in [end, end + WEEK] {
                assert_eq!(step(&mut bonds, end, &[], &[], &[]).minted.len(), 0);
                let held = bonds.get(&at).unwrap();
                assert_eq!((held.end, held.since, held.live()), (end + WEEK, height, true));
            }
            // It holds less than it was posted for.
            let mut held = bonds.get(&at).unwrap().clone();
            held.value -= 1;
            bonds.put(at, Some(held));
            step(&mut bonds, end + 2 * WEEK, &[], &[], &[]);
            assert!(bonds.get(&at).unwrap().returning);
        }
    }

    #[test]
    fn once_terms_are_short_a_vote_and_a_period_s_pay_are_answered_for_two_periods() {
        let (mut bonds, posting) = (Bonds::default(), post(1, 7, BOND));
        let at = posting.id();
        step(&mut bonds, SHORT + 1, &[posting], &[], &[]);
        let end = bonds.get(&at).unwrap().end;
        step(&mut bonds, SHORT + 2, &[change(3, Bond::Leave(at))], &[], &[]);
        assert!(step(&mut bonds, end, &[], &[], &[(at, name(7), 40)]).minted.is_empty(), "it voted");
        assert_eq!((bonds.owed(&name(7), end + SHORT_HOLD - 1), bonds.owed(&name(7), end + SHORT_HOLD)), (40, 0));
        let answers = |height| bonds.answers(&name(7), end - 1, height);
        assert_eq!((answers(end - 1 + SHORT_HOLD), answers(end + SHORT_HOLD)), (Some(at), None));
        let last = step(&mut bonds, end + SHORT_HOLD, &[], &[], &[]).minted;
        assert_eq!((last.len(), last[0].value, last[0].index, bonds.total()), (1, BOND + 40, 1, 0));
    }

    /// The block decides, not the vote in it: every node takes the same.
    #[test]
    fn at_the_height_terms_are_short_from_a_block_judges_by_its_own_and_a_bond_returned_keeps_its_end() {
        let mut bonds = Bonds::default();
        let at = stands(&mut bonds, 0, BOND, 1);
        let one = bonds.get(&at).unwrap().clone();
        let answers = |bonds: &Bonds, after, height| bonds.answers(&keys::node_name(&key(0)), after, height);
        assert_eq!(answers(&bonds, SHORT - 1 - HOLD, SHORT - 1), Some(at), "the last block of the long time");
        assert_eq!(
            (answers(&bonds, SHORT - HOLD, SHORT), answers(&bonds, SHORT - SHORT_HOLD, SHORT)),
            (None, Some(at))
        );
        let mut held = one.clone();
        (held.end, held.leaving) = (SHORT - 1, true);
        bonds.put(at, Some(held));
        step(&mut bonds, SHORT - 1, &[], &[], &[]);
        assert_eq!(bonds.get(&at).unwrap().end, SHORT - 1 + HOLD);
        assert!(answers(&bonds, SHORT - 2, SHORT - 2 + SHORT_HOLD).is_some());
        assert!(answers(&bonds, SHORT - 2, SHORT - 1 + SHORT_HOLD).is_none());
        assert_eq!(step(&mut bonds, SHORT - 1 + HOLD, &[], &[], &[]).minted[0].value, BOND);
        // The step from which no vote may be shown any more is the first one, on either side.
        for last in
            [1, SHORT - HOLD - 5, SHORT - HOLD, SHORT - SHORT_HOLD - 5, SHORT - SHORT_HOLD, SHORT - 1, SHORT + 9]
        {
            let mut held = one.clone();
            held.names = vec![(held.name, 1, last + 1)];
            let free = held.free(last);
            assert!(may(last, free - 1) && !may(last, free), "{last}: {free}");
        }
    }
}
