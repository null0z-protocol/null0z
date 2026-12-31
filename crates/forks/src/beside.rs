//! The mined chain beside the one that runs code, from the height on at which relays make the blocks (spec: "Final
//! blocks", "Relays make the blocks").
//!
//! Below `money::RELAYS_FROM` they are one chain. From there on a mined block carries its reward alone and stands on
//! the mined one before it, and a relay's block stands on the last final one and takes in mined blocks by naming the
//! newest: so the mined chain is chosen by its work, as before, among those with every mined block that a final one
//! took in, and the active chain by the votes. Once no block has become final for long (`turns::opens`), mined blocks carry
//! payments again. They go on the active chain above the last final block, those of the mined chain with the most work.
//!
//! A relay's block has no work, so it is taken only from a caller that knows a voter's signature for it
//! ([`Forks::proposed`]). It is checked whole and taken off again: until its votes are there it is one of several.

use super::settled::Line;
use super::{DEEPEST, Forks, Known, NOWHERE, Refused, check};
use chain::Header;
use hash::Digest;
use money::RELAYS_FROM;
use state::{Block, Machine, Reject, State};
use std::borrow::Cow;
use turns::{Kind, TAKEN, before};
use tx::Proved;

/// Mined blocks that lie on one before relays take it in: one so deep is seldom left. Provisional.
pub const RIPE: u64 = 6;

/// A block's place among those that run code.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) struct Run {
    /// How many of them come before it: its height, below `money::RELAYS_FROM`.
    pub number: u64,
    /// The one before it.
    pub prev: Digest,
    /// The newest mined block whose reward came in with it, by its height on the mined chain and its ID.
    pub mined: (u64, Digest),
}

impl Run {
    /// How many bytes [`Run::encode`] makes.
    pub const BYTES: usize = 8 + 64 + 8 + 64;

    /// Its bytes, for whoever keeps it.
    pub fn encode(&self) -> Vec<u8> {
        [&self.number.to_le_bytes()[..], &self.prev, &self.mined.0.to_le_bytes(), &self.mined.1].concat()
    }

    /// What [`Run::encode`] wrote, from the front of `b`.
    pub fn decode(b: &mut &[u8]) -> Option<Run> {
        let number = |b: &mut &[u8]| Some(u64::from_le_bytes(*tx::take(b)?));
        Some(Run { number: number(b)?, prev: *tx::take(b)?, mined: (number(b)?, *tx::take(b)?) })
    }
}

/// Whether a header is of a time in which relays make the blocks.
pub(super) fn relayed(h: &Header) -> bool {
    h.difficulty == 0 || money::relays_make(h.height)
}

impl Forks {
    /// The place of the block `id` among those that run code, if it is known here and one of them.
    pub(super) fn run(&self, id: &Digest) -> Option<Run> {
        self.known(id)?.run(id)
    }

    /// The place of the block `id` among those that run code: its height, below `money::RELAYS_FROM`. None for one that
    /// is not known here or runs none.
    #[must_use]
    pub fn number(&self, id: &Digest) -> Option<u64> {
        self.run(id).map(|run| run.number)
    }

    /// The step of time the active chain's block `id` was made in: its height, but for one mined once relays make them.
    #[must_use]
    pub fn step(&self, id: &Digest) -> Option<u64> {
        let number = self.number(id)?;
        Some(self.state.course().map_or(number, |course| course.of(number)))
    }

    /// Whether the block `id` is known here as final: the last final one or before it.
    #[must_use]
    pub fn is_final(&self, id: &Digest) -> bool {
        self.last.as_ref().is_some_and(|last| self.number(id) <= Some(last.at.0)) && self.on(id)
    }

    /// The mined block that every mined chain has to go through: the last final one, or the last whose reward came in
    /// with that.
    #[must_use]
    pub fn fixed(&self) -> Option<Digest> {
        let (_, last) = self.last.as_ref()?.at;
        Some(self.run(&last).map_or(last, |run| run.mined.1))
    }

    /// Whether this node knows what to think of the block `id`: it has checked it whole, or found that it breaks a
    /// rule.
    #[must_use]
    pub fn judged(&self, id: &Digest) -> bool {
        self.checked(id) || self.bad.contains(id)
    }

    /// The active chain's `number`th block.
    fn nth(&self, number: u64) -> Option<Digest> {
        self.at(usize::try_from(number).ok()?)
    }

    /// The `number`th block on the chain of those that run code that ends with block `id`.
    fn numbered(&self, id: &Digest, number: u64) -> Option<Digest> {
        let mut at = *id;
        loop {
            let run = self.run(&at)?;
            if run.number <= number {
                return (run.number == number).then_some(at);
            }
            if self.nth(run.number) == Some(at) {
                return self.nth(number);
            }
            at = run.prev;
        }
    }

    /// Whether the chain of blocks that run code that ends with block `id` goes through the one `at` is, by its number
    /// and ID.
    pub(super) fn passes(&self, id: &Digest, at: (u64, Digest)) -> bool {
        self.numbered(id, at.0) == Some(at.1)
    }

    /// This node's mined chain's block at `height`.
    #[must_use]
    pub fn mined_at(&self, height: u64) -> Option<Digest> {
        let (line, at) = self.line(height)?;
        line.get(at)
    }

    /// Where this node's mined chain has its block at `height`, if it is that long.
    pub(super) fn line(&self, height: u64) -> Option<(&Line, usize)> {
        let above = height.checked_sub(RELAYS_FROM);
        let line = if above.is_some() { &self.tickets } else { &self.active };
        Some((line, usize::try_from(above.unwrap_or(height)).ok()?))
    }

    /// How many blocks this node's mined chain has: the height the next takes.
    #[must_use]
    pub fn mined(&self) -> u64 {
        let below = self.active.len().min(usize::try_from(RELAYS_FROM).unwrap_or(usize::MAX));
        (below + self.tickets.len()) as u64
    }

    /// The last block of this node's mined chain.
    #[must_use]
    pub fn mined_tip(&self) -> Option<Digest> {
        self.mined_at(self.mined().checked_sub(1)?)
    }

    /// The work of this node's mined chain.
    pub(super) fn total(&self) -> u128 {
        self.mined_tip().and_then(|id| self.known(&id)).map_or(0, |known| known.total)
    }

    /// Whether a mined chain is to be this node's as far as is known: since the last final block, and above the height
    /// `from`, no block that carries payments broke a rule on it, nor did the program fail on one.
    fn fair(&self, tip: &Digest, from: u64) -> bool {
        let last = self.last.as_ref().and_then(|last| self.run(&last.at.1)).map_or(0, |last| last.mined.0);
        let mut at = tip;
        while !(self.bad.is_empty() && self.faults.is_empty())
            && let Some(Known { header, .. }) = self.blocks.get(at).filter(|known| known.header.height > last.max(from))
        {
            if self.bad.contains(at) || self.refuses(at) {
                return false;
            }
            at = &header.prev;
        }
        true
    }

    /// Whether the mined block `id` becomes the end of this node's mined chain, `total` being its chain's work: it has
    /// more, or this node's does not go through the last final block.
    pub(super) fn leads(&self, id: &Digest, total: u128) -> bool {
        let astray = self.mined_tip().is_some_and(|tip| !self.holds(&tip));
        self.holds(id) && (total > self.total() || astray) && self.fair(id, 0)
    }

    /// Of the mined chains through the last final block, and through `id` if one is named, the one with the most work.
    pub(super) fn heaviest(&self, id: Option<&Digest>) -> Option<Digest> {
        let height = id.and_then(|id| self.header(id)).map_or(0, |h| h.height);
        let through = |tip: &Digest| id.is_none_or(|id| self.ancestor(tip, height) == *id);
        let chains =
            self.blocks.iter().filter(|(_, known)| known.header.difficulty > 0 && known.header.height >= height);
        let chains =
            chains.filter(|(tip, _)| through(tip) && (id.is_some() || self.holds(tip)) && self.fair(tip, height));
        chains.max_by_key(|(tip, known)| (known.total, **tip)).map(|(tip, _)| *tip)
    }

    /// Makes the mined chain that ends in `tip` this node's, and the active chain end in the last block of it that runs
    /// code above the last final one, or in that. If a block there breaks a rule both stay as they were.
    pub(super) fn follow(
        &mut self,
        tip: Digest,
        now: u64,
        proof_ok: &(impl Fn(Proved<'_>) -> bool + Sync),
    ) -> Result<(), Refused> {
        let (mut new, mut at, mut keep) = (vec![], tip, 0);
        while let Some(header) = self.header(&at)
            && let Some(above) = header.height.checked_sub(RELAYS_FROM)
        {
            if self.mined_at(RELAYS_FROM + above) == Some(at) {
                keep = usize::try_from(above).map_or(0, |above| above + 1);
                break;
            }
            new.push(at);
            at = header.prev;
        }
        check(keep >= self.tickets.settled(), Refused::Deep)?;
        let end = self.runs_to(tip);
        let old = self.tickets.split_off(keep);
        self.tickets.extend(new.into_iter().rev());
        let switched = self.switch(end, now, proof_ok);
        if switched.is_err() {
            self.tickets.split_off(keep);
            self.tickets.extend(old);
        }
        switched
    }

    /// The last block that runs code on the mined chain that ends in `tip`, above the last final one, or that.
    fn runs_to(&self, tip: Digest) -> Digest {
        let last = self.last.as_ref().map(|last| last.at);
        let taken = last.and_then(|(_, id)| self.run(&id)).map(|run| run.mined.0);
        let mut at = tip;
        while let Some(known) = self.known(&at) {
            if known.run(&at).is_some() && last.is_none_or(|last| self.passes(&at, last)) {
                return at;
            }
            if taken >= Some(known.header.height) {
                break;
            }
            at = known.header.prev;
        }
        last.map_or(tip, |(_, id)| id)
    }

    /// Where the mined block of header `h`, which its parent's chain takes, stands among those that run code: none if
    /// it carries its reward alone. The final block it names is one this node knows as final too, if it is `new` here,
    /// and not one before that of the block it stands on; and what that took in is on its chain.
    pub(super) fn stands(&self, block: &Block, new: bool) -> Result<Option<Run>, Refused> {
        let h = &block.header;
        let named = |id: &Digest| (*id != [0; 64]).then_some(*id);
        let last = match named(&h.last) {
            None => None,
            Some(id) => {
                let run = self.run(&id).ok_or(Refused::Last)?;
                check(!new || self.is_final(&id), Refused::Last)?;
                Some((id, run))
            }
        };
        let before = self.header(&h.prev).ok_or(Refused::Orphan)?;
        let lower =
            named(&before.last).is_some_and(|id| self.run(&id).map(|run| run.number) > last.map(|(_, run)| run.number));
        let through = |(_, run): &(Digest, Run)| {
            run.mined.0 <= before.height && self.ancestor(&h.prev, run.mined.0) == run.mined.1
        };
        check(!lower && last.as_ref().is_none_or(through), Refused::Header)?;
        if turns::kind(h, turns::opens(last.and_then(|(id, _)| self.header(&id)).as_ref())) == Kind::Ticket {
            return state::ticket(block).map(|()| None).map_err(Refused::Invalid);
        }
        state::rewarded(block).map_err(Refused::Invalid)?;
        let mut at = h.prev;
        let on = loop {
            let known = self.header(&at).ok_or(Refused::Orphan)?;
            match (last, self.run(&at)) {
                (Some((id, run)), _) if run.mined.0 >= known.height => break id,
                (None, Some(_)) => break at,
                (Some((id, run)), Some(_)) if self.passes(&at, (run.number, id)) => break at,
                _ => at = known.prev,
            }
        };
        let run = self.run(&on).ok_or(Refused::Orphan)?;
        let most = run.mined.0 + TAKEN as u64;
        let mined = if h.height <= most { (h.height, h.id()) } else { (most, self.ancestor(&h.prev, most)) };
        Ok(Some(Run { number: run.number + 1, prev: on, mined }))
    }

    /// Where a relay's block of header `h` stands, and the work of the mined chain up to the block it names.
    fn stands_on(&self, h: &Header) -> Result<(u128, Run), Refused> {
        let on = self.run(&h.prev).ok_or(Refused::Orphan)?;
        let named = self.known(&h.last).ok_or(Refused::Last)?;
        let (number, mined) = (on.number + 1, (named.header.height, h.last));
        let taken = mined.0.checked_sub(on.mined.0).is_some_and(|taken| taken <= TAKEN as u64);
        let fits = h.difficulty == 0 && h.nonce == number && named.header.difficulty > 0;
        check(
            fits && money::relays_make(number) && taken && self.ancestor(&h.last, on.mined.0) == on.mined.1,
            Refused::Header,
        )?;
        Ok((named.total, Run { number, prev: h.prev, mined }))
    }

    /// Takes in a relay's `block` that one of the relays that vote signed as its proposal, or that is shown to be
    /// final: it has no work of its own, so the caller has seen to that. One on the last final block is checked whole,
    /// `after` is shown the state it leaves, and the active chain is then as it was ([`Forks::checked`]); another is
    /// kept for [`Forks::finish`].
    ///
    /// # Errors
    /// Why it was refused, or why it could not be checked.
    pub fn proposed(
        &mut self,
        block: &Block,
        now: u64,
        proof_ok: impl Fn(Proved<'_>) -> bool + Sync,
        after: impl FnOnce(&State),
    ) -> Result<(), Refused> {
        self.whole(|forks| forks.propose(block, now, &proof_ok, after))
    }

    fn propose(
        &mut self,
        block: &Block,
        now: u64,
        proof_ok: &(impl Fn(Proved<'_>) -> bool + Sync),
        after: impl FnOnce(&State),
    ) -> Result<(), Refused> {
        let (id, h) = (block.header.id(), &block.header);
        if self.known(&id).is_none() {
            state::unmerged(block).map_err(Refused::Invalid)?;
            let (total, run) = self.stands_on(h)?;
            let at = self.keeps(block, &[0; 32], proof_ok)?;
            self.blocks.insert(id, Known { header: h.clone(), total, at, run: Some(Box::new(run)) });
        }
        let next = self.last.as_ref().is_some_and(|last| last.at.1 == h.prev);
        let Some(tip) = self.active.last().filter(|_| next) else { return Ok(()) };
        check(!self.bad.contains(&id), Refused::Header)?;
        self.switch(id, now, proof_ok)?;
        after(&self.state);
        self.switch(tip, now, &|_| true)
    }

    /// Keeps a relay's `block` that has come without its payments' proofs, whole but for them, for a
    /// [`Forks::finish`] that [`Forks::trusts`] it: without that it never runs.
    ///
    /// # Errors
    /// Why it was refused, or if this is an archive node.
    pub fn without(&mut self, block: &Block) -> Result<(), Refused> {
        self.whole(|forks| {
            let (id, h) = (block.header.id(), &block.header);
            if forks.known(&id).is_some() {
                return Ok(());
            }
            state::unmerged(block).map_err(Refused::Invalid)?;
            let (total, run) = forks.stands_on(h)?;
            let fits = block.encode().len() <= tx::BLOCK && block.rooted();
            check(fits && !forks.archive, Refused::Header)?;
            let at = forks.records(block, &[0; 32], NOWHERE)?;
            forks.blocks.insert(id, Known { header: h.clone(), total, at, run: Some(Box::new(run)) });
            Ok(())
        })
    }

    /// The relay's block on the last final one that `make` makes of the state there, and why it would be refused, if it
    /// would. Nothing here is changed by it, and it is not kept: that is for [`Forks::proposed`], once it is proposed.
    ///
    /// # Errors
    /// If the disk fails.
    pub fn makes(
        &mut self,
        now: u64,
        proof_ok: impl Fn(Proved<'_>) -> bool + Sync,
        make: impl FnOnce(&mut State, &Machine) -> Option<Block>,
    ) -> Result<Option<(Block, Option<Refused>)>, Refused> {
        let last = self.last.as_ref().map(|last| last.at.1);
        let Some((last, tip)) = last.zip(self.active.last()) else { return Ok(None) };
        self.switch(last, now, &|_| true)?;
        let block = make(&mut self.state, &self.machine);
        let own = block.map(|block| {
            let run = self.stands_on(&block.header).map(|(_, run)| run);
            let refused = run.and_then(|run| self.follows(&block, run, now, &proof_ok)).err();
            (block, refused)
        });
        self.switch(tip, now, &|_| true)?;
        Ok(own)
    }

    /// Tries `block`, which stands at `run`, by every rule on the active chain's last block. Nothing is changed by it.
    fn follows(
        &mut self,
        block: &Block,
        run: Run,
        now: u64,
        proof_ok: &(impl Fn(Proved<'_>) -> bool + Sync),
    ) -> Result<(), Refused> {
        // A mined one whose own reward comes in with it is not among the blocks known here.
        let own = run.mined.1 == block.header.id();
        let before = if own { (run.mined.0 - 1, block.header.prev) } else { run.mined };
        let mined = self.taken_in(&Run { mined: before, ..run })?;
        let mined: Vec<&Block> = mined.iter().chain(own.then_some(block)).collect();
        let undo = self.judges(block, |state, machine| state.relayed(block, &mined, now, proof_ok, machine))?;
        self.state.undo(undo);
        Ok(())
    }

    /// Fills in what a mined block that carries payments again says of the state it stands on
    /// ([`State::completes`]).
    ///
    /// # Errors
    /// Why no such block can be made.
    pub fn completes(&mut self, block: &mut Block) -> Result<(), Reject> {
        self.judges_tip();
        self.state.completes(block, &self.machine)
    }

    /// Tries a mined block that carries payments again, before it has any work, by every rule of what it carries. It is
    /// not kept, and nothing here is changed by it.
    ///
    /// # Errors
    /// Why it would be refused.
    pub fn tries(
        &mut self,
        block: &Block,
        now: u64,
        proof_ok: impl Fn(Proved<'_>) -> bool + Sync,
    ) -> Result<(), Refused> {
        self.whole(|forks| {
            let run = forks.stands(block, true)?.ok_or(Refused::Header)?;
            forks.follows(block, run, now, &proof_ok)
        })
    }

    /// The headers of the blocks that run code, at most `most`, from the block `id` back to where relays begin to make
    /// them, the newest first. Of the mined ones among them those that a relay's block stands on or that name a final
    /// one: so each header names the next ([`before`]), and who knows the first to be final knows it of all.
    #[must_use]
    pub fn ran(&self, id: &Digest, most: usize) -> Vec<Header> {
        let (mut headers, mut at, mut next) = (vec![], *id, *id);
        let number = self.number(id).filter(|_| self.is_final(id)).and_then(|number| usize::try_from(number).ok());
        let mut end = number.map_or(0, |number| number + 1);
        loop {
            let run = self.back_from(end, most - headers.len());
            if run.is_empty() {
                return headers;
            }
            end -= run.len();
            for known in run.into_iter().rev() {
                let Some(run) = known.run.filter(|_| relayed(&known.header)) else { return headers };
                if at == next {
                    next = before(&known.header);
                    headers.push(known.header);
                }
                at = run.prev;
            }
        }
    }

    /// What is known of the last of the active chain's blocks below the number `end`, in their order: the last alone if
    /// it is in memory, or as many as `most` with one read.
    fn back_from(&self, end: usize, most: usize) -> Vec<Known> {
        let from = end.saturating_sub(most);
        if from == end || end <= self.active.settled() {
            return self.active.run(from, end - from);
        }
        let last = self.active.get(end - 1).and_then(|id| self.known(&id));
        last.map(Cow::into_owned).into_iter().collect()
    }

    /// Takes in a relay's block read back from the block files, without checking it: if it is final, the chain it is on
    /// is checked as it becomes the active one.
    pub(super) fn put_back(&mut self, header: Header, at: store::At) -> Result<bool, Refused> {
        let (total, run) = self.stands_on(&header)?;
        self.blocks.insert(header.id(), Known { header, total, at, run: Some(Box::new(run)) });
        Ok(false)
    }

    /// Whether the active chain would have to give up more than `DEEPEST` blocks for the relay's block at `run`.
    pub(super) fn gives_up(&self, run: &Run) -> bool {
        self.active.len() as u64 > run.number.saturating_add(DEEPEST)
    }

    /// The mined blocks whose rewards come in with a block at `run`, in their order.
    pub(super) fn taken_in(&self, run: &Run) -> Result<Vec<Block>, Refused> {
        let from = self.run(&run.prev).ok_or(Refused::Orphan)?.mined;
        let (mut taken, mut at) = (vec![], run.mined.1);
        while at != from.1 {
            let known = self.known(&at).filter(|known| known.header.height > from.0);
            let known = known.ok_or(Refused::Invalid(Reject::Mined))?;
            taken.push(self.read(known.at, false)?.0);
            at = known.header.prev;
        }
        taken.reverse();
        Ok(taken)
    }

    /// Lets the mined chain go through what the last final block took in: the one with the most work of those that do.
    /// What broke a rule on another chain than the final one's breaks none any more, for it never runs. `anew` if none
    /// was chosen yet, for the node has only opened.
    pub(super) fn beside(
        &mut self,
        anew: bool,
        now: u64,
        proof_ok: &(impl Fn(Proved<'_>) -> bool + Sync),
    ) -> Result<(), Refused> {
        if self.state.course().is_none() {
            return Ok(());
        }
        let (last, bad) = (self.last.as_ref().map(|last| last.at), std::mem::take(&mut self.bad));
        let marked = bad.len();
        self.bad = bad.into_iter().filter(|id| last.is_none_or(|last| self.passes(id, last))).collect();
        let goes_on = marked == self.bad.len() && self.mined_tip().is_some_and(|tip| self.holds(&tip));
        if goes_on && !anew {
            return Ok(());
        }
        while let Some(tip) = self.heaviest(None) {
            match self.follow(tip, now, proof_ok) {
                Err(Refused::Disk(e)) => return Err(Refused::Disk(e)),
                // One of its blocks breaks a rule, or the program fails on it, which is known now: the next heaviest has
                // its turn.
                Err(Refused::Invalid(_) | Refused::Fault) if self.heaviest(None) != Some(tip) => {}
                _ => break,
            }
        }
        Ok(())
    }

    /// The newest mined block that a relay's block on the last final one may name: with [`RIPE`] others on it, or the
    /// one named before.
    #[must_use]
    pub fn ripest(&self) -> Option<Digest> {
        let (from, id) = self.run(&self.last.as_ref()?.at.1)?.mined;
        let ripe = (self.mined().saturating_sub(1 + RIPE)).min(from + TAKEN as u64);
        if ripe > from { self.mined_at(ripe) } else { Some(id) }
    }

    /// Whether the mined block that the relay's block `id` names is the one named before it, or one of this node's
    /// mined chain with [`RIPE`] others on it.
    #[must_use]
    pub fn ripe(&self, id: &Digest) -> bool {
        let Some(Run { prev, mined, .. }) = self.run(id) else { return false };
        let deep = mined.0 + RIPE < self.mined() && self.mined_at(mined.0) == Some(mined.1);
        deep || self.run(&prev).is_some_and(|before| before.mined == mined)
    }
}
