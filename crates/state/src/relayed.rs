//! Blocks once relays make them (spec: "Final blocks", "Relays make the blocks").
//!
//! A height is then a step of time and may have many blocks. A block comes in two parts: every step after the last one
//! passes first, each with all that falls due in it, for much waits for one height exactly (`State::pass`); then come
//! the block's own payments. With it come in the rewards of the mined blocks it names, each of which waits from this
//! step on as it would from its own height; the fees are the relays'. A mined block that carries payments since the
//! relays make none is taken the same way.
//!
//! While the relays make none a wallet's view stands at the last final block, and what it pays names a root of then. So
//! no step that passes lets a root go. A block does, last of all, once its payments are in and its own roots are with
//! those of its step: a relay's block of all but the last `ANCHORS` steps, a mined one of the oldest past `ENTRIES`
//! entries or `ROOTS` roots. The list is in the state, so every node lets go of the same.
//!
//! Nothing of a mined block's own header is judged here but that it stands on the one before: its work, difficulty and
//! time are the mined chain's (`crates/forks`). Nor whether a relay's block is final: that is for its votes to say.

use super::anchors::Roots;
use super::full::steps;
use super::{ANCHORS, Block, ENTRIES, HELD, Passed, Proved, Reject, State, Undo, VERSION, check};
use calls::Machine;
use coinbase::Registry;
use coinbase::bonds::{Bonds, Step};
use hash::Digest;
use std::ops::Range;
use turns::{Anchor, Before, Course, Settling, room};
use tx::{Bond, full};

/// What a state keeps once relays make the blocks.
#[derive(Clone, PartialEq, Eq)]
pub(super) struct Relayed {
    /// What follows from the blocks so far for the next.
    pub course: Course,
    /// The time contracts are told: the median of the last blocks that run code or what was told before, whichever is
    /// later. Blocks of relays may be dated before a mined one they stand on, so the median alone could fall.
    pub told: u64,
}

/// What a block changed beside an [`Undo`]'s own, once relays make the blocks.
pub(super) struct Turned {
    /// The steps that passed before it.
    pub passed: Vec<Passed>,
    pub course: Before,
    pub told: u64,
    /// The mined blocks whose rewards came in with it.
    pub taken: usize,
    /// The steps whose chance code reads since it.
    pub read: usize,
    /// What was set aside for voting, and the count of the relay whose place it settled.
    pub pot: u64,
    pub place: Option<Counted>,
    /// The roots it let go once its payments were in, the oldest step's first.
    pub gone: Vec<Roots>,
}

/// A relay by name, and the count of its places before one more was settled (`coinbase::registry::Votes::count`).
type Counted = ([u8; 32], Option<(u64, u64)>);

/// Whether the reward of a mined block is its miner's exactly, and of its own height on the mined chain: its notes'
/// `rho` is of that height, which no two mined blocks share, so no two rewards can be of one `rho` however many come in
/// at one step. No fees are in it: they are the relays'.
///
/// # Errors
/// [`Reject::Coinbase`].
pub fn rewarded(block: &Block) -> Result<(), Reject> {
    let own = block.coinbase.height == block.header.height;
    check(own && coinbase::valid(&block.coinbase, 0), Reject::Coinbase)
}

/// The rules for a mined block that carries its reward alone, but for its work and its place on the mined chain.
///
/// # Errors
/// The first it breaks.
pub fn ticket(block: &Block) -> Result<(), Reject> {
    let h = &block.header;
    check(h.tree == [0; 64] && h.state == [0; 64], Reject::State)?;
    let empty = block.txs.is_empty() && block.reports.is_empty() && block.wrongs.is_empty() && block.results.is_empty();
    check(empty && block.merge.is_empty() && block.rooted(), Reject::Txs)?;
    rewarded(block)
}

/// The course of the relays' blocks from the block `id` on, the last mined one that carries payments before they make
/// them, `bonds` being the relays after it.
#[must_use]
pub fn begins(anchor: Anchor, id: Digest, bonds: &mut Bonds) -> Course {
    bonds.steps(true);
    let registered = bonds.registered();
    let ends = registered.iter().filter_map(|(_, held)| Some((held.name, (held.links?, held.top.1)))).collect();
    Course::new(anchor, id, contract::chance(&id), bonds.counts(), ends)
}

/// The last mined block whose reward comes in with `block`, `mined` being all of them in their order, itself the last
/// if it is one, and the place of the draw it settles.
///
/// # Errors
/// If they do not follow the last that came in, are not those it names or do not pay as their heights have it, or its
/// link is not the place's.
pub fn brings(course: &Course, block: &Block, mined: &[&Block]) -> Result<((u64, Digest), Settling), Reject> {
    let (h, own, link) = (&block.header, block.header.difficulty == 0, block.link.as_ref());
    let last = course.after(mined.iter().map(|mined| &mined.header)).ok_or(Reject::Mined)?;
    let named = if own { last.1 == h.last } else { last.1 == h.id() || mined.len() == turns::TAKEN };
    check(named, Reject::Mined)?;
    mined.iter().try_for_each(|mined| rewarded(mined))?;
    let settling = if own { course.settling(h.time, link) } else { link.is_none().then(Settling::closed) };
    Ok((last, settling.ok_or(Reject::Link)?))
}

/// What follows from `block`, of the step `height`, for the next, its payments being in `relays`: the same for a node's
/// state and a wallet's view. `last` and `settling` are what it [`brings`]; `before` and `step` take in what it
/// changes. Returns the heights whose steps code reads from now on, and the relay whose place was settled.
pub fn follows(
    (course, relays): (&mut Course, &mut Registry),
    (block, height): (&Block, u64),
    (last, settling): ((u64, Digest), Settling),
    before: &mut Before,
    step: &mut Step,
) -> (Range<u64>, Option<Counted>) {
    let (h, voters, open) = (&block.header, relays.bonds.counts(), settling.open);
    let place = settling.by.map(|name| (name, relays.votes.count(name, settling.shown())));
    let read = course.take(((h.difficulty == 0).then_some(h.time), last), settling, voters, before);
    for claim in block.txs.iter().filter_map(|tx| tx.bond.as_ref()?.claim()) {
        if let Some(end) = &claim.end {
            course.joins(claim.name(), (**end, claim.until), before);
        }
    }
    if open {
        relays.bonds.unlisted(height, |name| course.lists(name), step);
    }
    (read, place)
}

/// The relay that made `block`, the next after the `number`th, `course` being what follows from that one: whose turn
/// was the round it names, as the votes have it (`finality::turn`). `None` for a mined one.
#[must_use]
pub fn maker(course: &Course, number: u64, block: &Block) -> Option<[u8; 32]> {
    let relays = course.proposers(number);
    let own = block.header.difficulty == 0 && !relays.is_empty();
    own.then(|| relays[finality::turn(block.round, relays.len())].0)
}

impl State {
    /// What follows from the relays' blocks for the next, once they make them.
    #[must_use]
    pub fn course(&self) -> Option<&Course> {
        self.relayed.as_ref().map(|relayed| &relayed.course)
    }

    /// What followed for the next before the last blocks, given what takes each of them back, the tip's last. `None` if
    /// relays did not make the blocks yet.
    #[must_use]
    pub fn course_before<'a>(&self, undos: impl DoubleEndedIterator<Item = &'a Undo>) -> Option<Course> {
        let mut course = self.course()?.clone();
        undos.rev().try_for_each(|undo| undo.turned.as_ref().map(|turned| course.undo(turned.course.clone())))?;
        Some(course)
    }

    /// The step of the block that is `number`th, which is how a vote names the final one it was given after; its height
    /// while each height has one block. `None` for one of the relays' that is not there yet.
    #[must_use]
    pub fn voted(&self, number: u64) -> Option<u64> {
        let Some(course) = self.course() else { return Some(number) };
        (number < self.blocks.size()).then(|| course.of(number))
    }

    /// Whether the relay that `change` names may take its name by what is drawn: not while a relay that gave it up, be it
    /// the same one, may still have a place in an epoch that is.
    pub(super) fn undealt(&self, change: &Bond) -> bool {
        let live = |name| self.relays.bonds.iter().any(|(_, held)| held.live() && held.name == name);
        let dealt = |name| self.course().is_some_and(|course| course.deals(&name));
        change.name().is_none_or(|name| !dealt(name) || live(name))
    }

    /// What of `whole` a block's place in time gives it room for: a relay's that of its turns, or all for one transaction
    /// alone in the first turn of a step by the clock, and a mined one a step's.
    pub(super) fn room_for(&self, block: &Block, whole: u64) -> u64 {
        let before = self.history.back().map_or(0, |&(time, _)| time);
        let lone = block.txs.len() == 1 && turns::wide(block.header.time);
        let turned = self.relayed.is_some() && block.header.difficulty == 0 && !lone;
        if turned { room(whole, before, block.header.time) } else { whole }
    }

    /// Whether the calls of `block` take no more steps than it has: a relay's no more than `full::RELAYED`, however
    /// many turns it has room for.
    pub(super) fn has_steps_for(&self, block: &Block) -> bool {
        let own = self.relayed.is_some() && block.header.difficulty == 0;
        let most = if own { full::RELAYED } else { full::BLOCK };
        steps(&block.txs) <= self.room_for(block, full::BLOCK).min(most)
    }

    /// Relays make the blocks from here on: the last block is the anchor their steps are counted from, and its height
    /// the step that runs.
    pub(super) fn switch(&mut self) {
        let (time, height) = (self.history.back().map_or(0, |&(time, _)| time), self.height.saturating_sub(1));
        let course = begins(Anchor { height, time }, self.tip, &mut self.relays.bonds);
        self.relayed = Some(Relayed { course, told: self.time() });
        self.height = height;
    }

    /// Takes [`State::switch`] back, before the anchor itself is taken off.
    pub(super) fn unswitch(&mut self) {
        if self.relayed.take().is_some() {
            self.relays.bonds.steps(false);
            self.height += 1;
        }
    }

    /// Checks `block` against every rule but its votes and, only if all hold, applies it: a relay's block, or a mined
    /// one that carries payments again, whose place on the mined chain the caller has judged. `mined` are the mined
    /// blocks whose rewards come in with it, in their order, itself the last if it is one. For the rest see
    /// [`State::apply`].
    ///
    /// # Errors
    /// The first rule the block breaks; the state is then unchanged.
    pub fn relayed(
        &mut self,
        block: &Block,
        mined: &[&Block],
        now: u64,
        proof_ok: impl Fn(Proved<'_>) -> bool + Sync,
        machine: &Machine,
    ) -> Result<Undo, Reject> {
        self.judged(|state| state.runs(block, mined, now, proof_ok, machine))
    }

    /// [`State::relayed`], but for a panic.
    fn runs(
        &mut self,
        block: &Block,
        mined: &[&Block],
        now: u64,
        proof_ok: impl Fn(Proved<'_>) -> bool + Sync,
        machine: &Machine,
    ) -> Result<Undo, Reject> {
        let (h, own) = (&block.header, block.header.difficulty == 0);
        let course = self.course().ok_or(Reject::Difficulty)?;
        check(h.version == VERSION, Reject::Version)?;
        check(h.time <= now.saturating_add(chain::FUTURE_LIMIT), Reject::Time)?;
        let step = course.step(h.time);
        if own {
            check(h.prev == self.tip, Reject::Prev)?;
            check(h.nonce == self.blocks.size() && h.height == step, Reject::Height)?;
            check(course.begins(h.time), Reject::Time)?;
            let pays = block.coinbase.rewards.len() + block.coinbase.public.len();
            check(block.coinbase.height == step && pays == 0, Reject::Coinbase)?;
            check(block.txs.len() <= HELD, Reject::Size)?;
        }
        check(h.state == self.root(), Reject::State)?;
        let (last, settling) = brings(course, block, mined)?;

        let before = course.before();
        let (passed, whole) = self.passes(step);
        let pot = self.relays.votes.pot;
        // The steps that passed are whole, and taken back whatever comes of the block.
        self.half = false;
        let taken = self.judged(|state| {
            check(whole, Reject::Full)?;
            state.taken(block, mined, state.last, proof_ok, machine)
        });
        match taken {
            Ok(mut undo) => {
                self.half = true;
                let gone = self.anchors.cut(if own { ANCHORS } else { ENTRIES });
                let (told, taken) = (self.time(), mined.len());
                let turned = Turned { passed, course: before, told, taken, read: 0, pot, place: None, gone };
                self.turn(block, last, settling, turned, &mut undo);
                self.half = false;
                Ok(undo)
            }
            Err(reject) => {
                self.back(passed, before);
                Err(reject)
            }
        }
    }

    /// Fills in what the header of `block` and its results say of the state before it and after its payments, for
    /// whoever makes it: of a relay's block all but its time, its link and the mined block it names. Payments, reports
    /// and wrongs that hold no more in the step it is of are left out: they were chosen before the steps up to it
    /// passed.
    ///
    /// # Errors
    /// Why no such block can be made.
    pub fn completes(&mut self, block: &mut Block, machine: &Machine) -> Result<(), Reject> {
        let course = self.course().ok_or(Reject::Difficulty)?;
        let (step, before) = (course.step(block.header.time), course.before());
        check(self.has_steps_for(block), Reject::Steps)?;
        block.header.state = self.root();
        if block.header.difficulty == 0 {
            (block.header.version, block.header.height) = (VERSION, step);
            (block.header.prev, block.header.nonce) = (self.tip, self.blocks.size());
            block.coinbase = coinbase::pay(step, &[], [0; 32]);
        }
        let (passed, whole) = self.passes(step);
        self.half = false;
        let filled = self.judged(|state| {
            check(whole, Reject::Full)?;
            state.fills(block, machine)
        });
        self.back(passed, before);
        filled
    }

    /// The part of [`State::completes`] once the steps up to `block` have passed: its payments, reports and wrongs, and
    /// what follows from them.
    fn fills(&self, block: &mut Block, machine: &Machine) -> Result<(), Reject> {
        block.txs.retain(|tx| self.still_admits(tx).is_ok());
        // Each beside those before it, as a block's are judged. Their signatures no step changes.
        let mut checks = self.relays.checks.clone();
        block.reports.retain(|report| checks.count(self.height, report));
        for wrong in std::mem::take(&mut block.wrongs) {
            block.wrongs.push(wrong);
            if !self.takes(&block.wrongs, block.header.time) {
                block.wrongs.pop();
            }
        }
        block.header.tree = self.tree_after(&block.txs).ok_or(Reject::Full)?;
        let asked = self.asks(&block.txs).ok_or(Reject::Steps)?;
        block.results = asked.came(&block.txs, machine).map_err(|_| Reject::Machine)?.results;
        block.header.txs = block.txs_root();
        Ok(())
    }

    /// Passes every step after the one that runs up to `step`, and says whether all of them passed: the state is
    /// [`State::half`] changed until the caller says otherwise. A stretch's lots are drawn by the
    /// draw's value: a block's ID is its maker's to choose.
    fn passes(&mut self, step: u64) -> (Vec<Passed>, bool) {
        self.half = true;
        let (mut passed, number) = (vec![], self.blocks.size());
        // A step passes by the rules of a height with one block.
        let Some(mut relayed) = self.relayed.take() else { return (passed, false) };
        let lot = *relayed.course.draw().value();
        self.height += 1;
        while self.height <= step {
            relayed.course.pass(number);
            let Some(one) = self.pass(&lot) else { break };
            passed.push(one);
        }
        let whole = self.height > step;
        self.height -= 1;
        self.relayed = Some(relayed);
        (passed, whole)
    }

    /// Takes the steps `passed` back, and with them what follows for the next block.
    fn back(&mut self, passed: Vec<Passed>, before: Before) {
        let Some(mut relayed) = self.relayed.take() else { return };
        self.half = true;
        relayed.course.undo(before);
        self.height += 1;
        passed.into_iter().rev().for_each(|passed| self.unpass(passed));
        self.height -= 1;
        self.relayed = Some(relayed);
        self.half = false;
    }

    /// What follows from `block` for the next, once its payments are in: `last` is the last mined block whose reward
    /// came in. `turned` and `undo` take in what it changes.
    fn turn(&mut self, block: &Block, last: (u64, Digest), settling: Settling, mut turned: Turned, undo: &mut Undo) {
        let (median, settled) = (chain::median(&self.times()), settling.open);
        let mut step = Step { before: std::mem::take(&mut undo.bonds), ..Step::default() };
        let Some(Relayed { course, told }) = &mut self.relayed else { return };
        *told = median.max(*told);
        let (at, brought) = ((block, self.height), (last, settling));
        let (read, place) = follows((course, &mut self.relays), at, brought, &mut turned.course, &mut step);
        let known = self.seen.len();
        self.seen.extend(read.map(|_| *course.draw().value()));
        (turned.read, turned.place, undo.bonds) = (self.seen.len() - known, place, step.before);
        if settled {
            self.renew(&undo.changed());
        }
        undo.turned = Some(turned);
    }

    /// Takes back what [`State::turn`] did and the steps that passed, once the block's payments are taken back.
    pub(super) fn turn_back(&mut self, turned: Turned) {
        self.relays.votes.pot = turned.pot;
        if let Some((name, had)) = turned.place {
            match had {
                Some(had) => self.relays.votes.places.insert(name, had),
                None => self.relays.votes.places.remove(&name),
            };
        }
        turned.gone.into_iter().rev().for_each(|roots| self.anchors.push_front(roots));
        self.back(turned.passed, turned.course);
        if let Some(relayed) = &mut self.relayed {
            relayed.told = turned.told;
        }
    }
}
