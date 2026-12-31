//! The wallet's view of the chain once relays make the blocks (spec: "Relays make the blocks"), taken as a node's state
//! takes it (`state::State::relayed`): a height is a step of time, which passes with all that falls due in it, and a
//! block of it brings in the rewards of the mined blocks it names. Such a block has no work: the votes that made it
//! final stand for it, and the link to a node reads up to the last final one by its proof.

use crate::ledger::{chunk, chunked};
use crate::node::{ASKED, AWAY, BEHIND, Reads, body, same};
use crate::public::{Came, came};
use crate::{Ledger, Node};
use chain::Header;
use coinbase::bonds::Step;
use hash::Digest;
use money::RELAYS_FROM;
use peer::{Final, Message};
use state::Block;
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::io::{self, Error, ErrorKind, Read, Write};
use std::sync::atomic::Ordering::Relaxed;
use turns::{Anchor, Course, Kind, TAKEN, before};
use zeroize::Zeroizing;

/// What a view keeps once relays make the blocks.
#[derive(Clone)]
pub struct Ran {
    /// What follows from the blocks so far for the next: among the rest, who votes on it.
    pub course: Course,
    /// The number of the next block.
    pub number: u64,
    /// The time contracts are told in the next block.
    pub told: u64,
    /// The step each reward that waits came in, in their order.
    came: VecDeque<u64>,
    /// The number of the block of each transaction that moved a transparent coin of the wallet's: its step may have
    /// several. The wallet's own, and no part of what every view shares ([`Ledger::chained`]).
    pub(crate) numbers: BTreeMap<Digest, u64>,
}

/// Where a reader of the chain stands once relays make the blocks.
pub struct Stand<'a> {
    /// The last block it read that ran code.
    pub id: Digest,
    /// That block's time.
    pub time: u64,
    /// The number of the next.
    pub number: u64,
    /// What follows for the next.
    pub course: &'a Course,
}

impl Ran {
    pub(crate) fn encode(&self) -> Vec<u8> {
        let came: Vec<u8> = self.came.iter().flat_map(|step| step.to_le_bytes()).collect();
        let moved = self.numbers.iter().flat_map(|(tx, number)| [&tx[..], &number.to_le_bytes()].concat());
        let numbers = [self.number, self.told].map(u64::to_le_bytes);
        [numbers.as_flattened(), &chunk(&came), &chunk(&moved.collect::<Vec<_>>()), &self.course.encode()].concat()
    }

    pub(crate) fn decode(b: &mut &[u8]) -> Option<Ran> {
        let [number, told] = [tx::take(b)?, tx::take(b)?].map(|n| u64::from_le_bytes(*n));
        let (came, torn) = chunked(b)?.as_chunks();
        let came = came.iter().map(|step| u64::from_le_bytes(*step)).collect();
        let (moved, worn) = chunked(b)?.as_chunks::<{ size_of::<Digest>() + 8 }>();
        let moved = moved.iter().map(|b| Some((*b.first_chunk()?, u64::from_le_bytes(*b.last_chunk()?))));
        let numbers = moved.collect::<Option<_>>()?;
        (torn.is_empty() && worn.is_empty()).then_some(Ran { number, told, came, numbers, course: Course::decode(b)? })
    }
}

impl Ledger {
    /// Relays make the blocks after the last one, whose `time` theirs are counted from.
    pub(crate) fn switch(&mut self, time: u64) {
        let (number, height) = (self.end.height, self.end.height.saturating_sub(1));
        let course = state::begins(Anchor { height, time }, self.end.id, &mut self.relays.bonds);
        let came = (number.saturating_sub(self.maturing.len() as u64)..number).collect();
        self.ran = Some(Ran { course, number, told: self.end.told(), came, numbers: BTreeMap::new() });
        self.end.height = height;
    }

    /// Where the view stands, if relays make the blocks after it.
    fn stand(&self) -> io::Result<Stand<'_>> {
        let ran = self.ran.as_ref().ok_or_else(odd)?;
        Ok(Stand { id: self.end.id, time: self.end.time(), number: ran.number, course: &ran.course })
    }

    /// The time a contract is told in the next block.
    #[must_use]
    pub fn told_time(&self) -> u64 {
        self.ran.as_ref().map_or_else(|| self.end.told(), |ran| ran.told)
    }

    /// Takes the next block that runs code once relays make them, with the `mined` ones before it whose rewards come in
    /// with it, in their order: its own comes in too if it is a mined one and there is room. Whether it is the chain's
    /// is for the caller to know, by the votes that made it final. `None` if it does not follow: the view may then be
    /// half changed and is of no use.
    pub fn runs(&mut self, block: Block, mined: Vec<Block>) -> Option<()> {
        let (h, own, id) = (&block.header, block.header.difficulty == 0, block.header.id());
        let itself = !own && mined.len() < turns::TAKEN;
        let all: Vec<&Block> = mined.iter().chain(itself.then_some(&block)).collect();
        let Ran { course, number, .. } = self.ran.as_ref()?;
        let (step, number) = (course.step(h.time), *number);
        let stands = !own || h.prev == self.end.id && h.nonce == number && h.height == step;
        let brought = state::brings(course, &block, &all).ok()?;
        (stands && block.rooted() && mined.iter().all(Block::rooted)).then_some(())?;
        let (count, worked) = (all.len(), all.iter().map(|mined| u128::from(mined.header.difficulty)).sum::<u128>());
        let had = self.moves.len();
        while self.end.height < step {
            self.passes()?;
        }
        let fees = block.txs.iter().try_fold(0u64, |sum, tx| sum.checked_add(tx.fee))?;
        let course = &self.ran.as_ref()?.course;
        let of = |named| if named < number { course.of(named) } else { step };
        self.relays.within((step, fees), &block.txs, &block.reports, &block.wrongs, of)?;
        self.comes((&block.txs, step), &came(&block)?, vec![], &[]).then_some(())?;
        if let Some(held) = self.busy.back_mut() {
            *held += block.txs.len();
        }
        self.end.runs(id, (h.time, h.difficulty));
        self.end.total += worked;
        let ran = self.ran.as_mut()?;
        let (mut before, mut changed) = (ran.course.before(), Step::default());
        state::follows((&mut ran.course, &mut self.relays), (&block, step), brought, &mut before, &mut changed);
        (ran.number, ran.told) = (number + 1, ran.told.max(self.end.told()));
        ran.came.extend(std::iter::repeat_n(step, count));
        ran.numbers.extend(self.moves[had..].iter().map(|moved| (moved.tx, number)));
        let tree = h.tree;
        if own {
            self.aged(step);
        }
        self.maturing.extend(mined.into_iter().chain(itself.then_some(block)).map(|mined| mined.coinbase));
        (self.root() == tree).then_some(())
    }

    /// Passes the next step, with what falls due in it (`state::State::pass`).
    fn passes(&mut self) -> Option<()> {
        let ran = self.ran.as_mut()?;
        self.end.height += 1;
        let (height, lot) = (self.end.height, *ran.course.draw().value());
        ran.course.pass(ran.number);
        let due = ran.came.iter().take_while(|step| coinbase::matures_at(**step) <= height).count();
        ran.came.drain(..due);
        let (matured, returned) = (self.maturing.drain(..due).collect(), self.relays.returned.clone());
        self.relays.next((height, &lot), &[], &[], &[])?;
        self.held(0);
        self.comes((&[], height), &Came::new(), matured, &returned).then_some(())
    }
}

/// The blocks that run code, each with the mined ones before it whose rewards come in with it, by their IDs.
type Way = Vec<(Digest, Vec<Digest>)>;

/// Headers read back from a final block to a view's last ([`Node::marked`]).
struct Back {
    /// Those of the part next to the view, the latest first.
    first: Vec<Header>,
    /// The last block of each part after it, a relay's own, the latest first.
    parts: Vec<Digest>,
    /// The time of the block it was read back from, if it is not the view's own last.
    time: Option<u64>,
}

/// How many steps later than the last block of a way another of it may be: a mined one is dated ahead of the clocks by
/// up to `chain::FUTURE_LIMIT`, and no relays' block after it is.
const AHEAD: u64 = chain::FUTURE_LIMIT / chain::TARGET + 1;

/// How many blocks before a view's last a node's last final one may be for the node to have nothing new, and not to be
/// behind: relays' blocks come every few seconds, and not to all nodes at once. Provisional.
const NEAR: u64 = 30;

/// An answer no honest node gives, or a chain that is not the ledger's.
fn odd() -> Error {
    ErrorKind::InvalidData.into()
}

/// A failure among the relays' blocks, which leaves the view as it was: never `InvalidData`, for which a wallet drops
/// its view and reads again from the first block.
fn whole(e: Error) -> Error {
    if e.kind() == ErrorKind::InvalidData { Error::other("the node shows no way to its last final block") } else { e }
}

impl<S: Read + Write> Node<S> {
    /// Brings `ledger` up to the newest final block the node knows, once relays make them, and returns the view to
    /// save. It ends at the block the node shows, whatever later one there is, and mined blocks after that are none of
    /// the view's until one of them or after them is final. A node whose last is up to [`NEAR`] blocks before the
    /// view's leaves the view as it is. One further back is behind it, and so is one that shows none to a view that has
    /// one. Nothing is asked where the reading is to end at a mined block ([`Node::until`]).
    ///
    /// # Errors
    /// As [`Node::follow`]'s, but `ledger` is as it was and goes on by another node.
    pub(crate) fn goes_on(&mut self, ledger: &mut Ledger, now: u64) -> io::Result<Option<Zeroizing<Vec<u8>>>> {
        if self.until.is_some() {
            return Ok(None);
        }
        let number = ledger.ran.as_ref().map_or(0, |ran| ran.number);
        let read = self.newest().and_then(|proof| match proof {
            Some(proof) if proof.block == ledger.end.id => Ok(None),
            // The final block's number is one more than that of the one it comes after.
            Some(proof) if proof.after.0.saturating_add(2) >= number => {
                // By this wallet's clock, whatever the node says: those who signed it are not even asked.
                if chain::outlived((ledger.end.height, ledger.end.time()), 0, now) {
                    return Err(Error::other(AWAY));
                }
                self.runs_to(ledger, &proof, now)
            }
            Some(proof) if proof.after.0.saturating_add(2 + NEAR) >= number => Ok(None),
            // None of the relays' own is final yet: the view is at the last block before them.
            _ if number == RELAYS_FROM => Ok(None),
            _ => Err(Error::new(ErrorKind::WouldBlock, BEHIND)),
        });
        read.map_err(whole)
    }

    /// The rest of [`Node::finally`] where the final block of `proof` is not among the mined ones before relays make
    /// them, whose `headers` follow the view of `ledger`: those are taken without their work, and then the relays'
    /// blocks up to the final one. If it does not lead back to them, or is too far from the view's last block for the
    /// relays' word, the work is done after all.
    ///
    /// # Errors
    /// As [`Node::follow`]'s.
    pub(crate) fn crosses(
        &mut self,
        ledger: &mut impl Reads,
        proof: &Final,
        headers: &[Header],
        now: u64,
        work: &(impl Fn(&[u8; 32], &[u8]) -> [u8; 32] + Sync),
    ) -> io::Result<Option<Zeroizing<Vec<u8>>>> {
        let (Some(start), (_, blocks)) = (ledger.chain(), ledger.end()) else { return Ok(None) };
        let part = self.part.take();
        let read = self.bodies(ledger, headers, now, None::<&fn(&[u8; 32], &[u8]) -> [u8; 32]>);
        let read = read.and_then(|_| self.runs_to(ledger.relayed().ok_or_else(odd)?, proof, now).map_err(whole));
        self.part = part;
        let far = chain::unlocked((blocks.saturating_sub(1), start.time()), ledger.end().1.saturating_add(1), now);
        let halted = read.as_ref().is_err_and(|e| e.kind() == ErrorKind::Interrupted);
        if !halted && (far || !matches!(read, Ok(Some(_)))) {
            self.hashed(start, headers, now, work)?;
        }
        read
    }

    /// Brings `ledger` up to the release's `block`, one since relays make them, and returns the view to save: none if
    /// the view is at that or a later one. The way is read back from the block, each header by its ID in the one after
    /// it, so no vote is asked for: to the view's last block, or to the last before relays make them, up to which the
    /// mined ones are then taken without their work. A view that ends before the block still is of another chain.
    ///
    /// # Errors
    /// `WouldBlock` if the block is not final at the node, and as [`Node::follow`]'s.
    pub(crate) fn reaches(
        &mut self,
        ledger: &mut impl Reads,
        now: u64,
        block: Digest,
    ) -> io::Result<Option<Zeroizing<Vec<u8>>>> {
        if ledger.end().0 == block {
            return Ok(None);
        }
        let from = ledger.relayed().and_then(|view| Some((view.end.id, view.ran.as_ref()?.number)));
        let Some(back) = self.marked(from, block, u64::MAX).map_err(whole)? else { return Ok(None) };
        if from.is_none() {
            let mut last = back.first.last().ok_or_else(|| Error::new(ErrorKind::WouldBlock, BEHIND))?.prev;
            loop {
                let header = self.header(last).map_err(whole)?;
                if header.height < RELAYS_FROM {
                    break;
                }
                last = header.prev;
            }
            self.unworked(ledger, now, (RELAYS_FROM - 1, last, [0; 64]))?;
        }
        let view = ledger.relayed().ok_or_else(odd)?;
        if let Some(read) = self.passes(view, back, (u64::MAX, None), |_, _| ()).map_err(whole)? {
            *view = read;
        }
        Ok(Some(view.encode()))
    }

    /// The rest of [`crate::checkpoint`] where relays make the blocks after the last of `there`, which was read with
    /// its work: the view at the last final block but one, the chain's work at the last, and the state there. The node
    /// is its maker's own. What it has final is held against the relays that the state has: they signed the last. A
    /// step under the first of the relays' has a mined block too and names none of theirs.
    pub(crate) fn past(mut self, mut there: Ledger, now: u64) -> io::Result<(Ledger, u128, Zeroizing<Vec<u8>>)> {
        let proof = self.newest()?.ok_or_else(|| Error::other("no block is final there: nothing written"))?;
        self.reaches(&mut there, now, proof.after.1)?;
        let state = there.chained().encode();
        let mut whole = there.copied().ok_or_else(odd)?;
        let mut on = Ledger::decode(there.viewer.clone(), &state).ok_or_else(odd)?;
        self.reaches(&mut whole, now, proof.block)?;
        self.reaches(&mut on, now, proof.block)?;
        if !money::relays_make(there.end.height) {
            return Err(Error::other("no block of the relays' is far enough from their first: nothing written"));
        }
        let ends = there.end.id == proof.after.1 && whole.end.id == proof.block;
        if !ends || !proof.enough(&there.voters(money::BACK)) {
            return Err(Error::other("the relays of this chain did not sign its last block: nothing written"));
        }
        same(&on, &whole)?;
        Ok((there, whole.end.total, state))
    }

    /// Brings `ledger` up to the final block of `proof` and returns the view to save. The proof must be enough by the
    /// relays that vote after the ledger's last block, which is not too old for their word (`chain::outlived`), and by
    /// those of its own decision, known once the block that names it is taken. If not, `ledger` stays as it is.
    fn runs_to(&mut self, ledger: &mut Ledger, proof: &Final, now: u64) -> io::Result<Option<Zeroizing<Vec<u8>>>> {
        let number = ledger.ran.as_ref().map_or(0, |ran| ran.number);
        // Decided before the view's last block, which is the last before the relays' own: none of theirs is final yet.
        if number == RELAYS_FROM && proof.after.0.saturating_add(1) < number {
            return Ok(None);
        }
        let enough = |ledger: &Ledger| proof.enough(&ledger.voters(money::BACK));
        if !enough(ledger) {
            return Err(Error::other("the relays this wallet knows did not sign the node's last block"));
        }
        // The final block's number is one more than that of the one it comes after.
        let most = proof.after.0.saturating_add(3).saturating_sub(number);
        let from = Some((ledger.end.id, number));
        let back = self.marked(from, proof.block, most)?.ok_or_else(|| Error::new(ErrorKind::WouldBlock, BEHIND))?;
        // Until the decision's own list is known, nothing of these blocks may show.
        let mut shown = proof.after.1 == ledger.end.id;
        let sees = |view: &Ledger, id: &Digest| shown |= *id == proof.after.1 && enough(view);
        let Some(view) = self.passes(ledger, back, (most, Some(now)), sees)? else {
            return Ok(None); // none of the relays' own is final yet
        };
        if !shown {
            return Err(odd());
        }
        *ledger = view;
        Ok(Some(ledger.encode()))
    }

    /// `ledger` after the blocks of `back`, each told to `sees` once it is taken: a copy, and it stays as it is. A part
    /// at a time, each from the last block of the one before, a relay's own that is final. None if there is nothing to
    /// take, and an error if by the clock's time `now` the view is too old to go by the relays it knows.
    fn passes(
        &mut self,
        ledger: &Ledger,
        back: Back,
        (most, now): (u64, Option<u64>),
        mut sees: impl FnMut(&Ledger, &Digest),
    ) -> io::Result<Option<Ledger>> {
        let old = (ledger.end.height, ledger.end.time());
        let step = ledger.stand()?.course.step(back.time.unwrap_or(old.1));
        let mut view = None::<Ledger>;
        let mut headers = Some(back.first);
        for part in back.parts.into_iter().rev().map(Some).chain([None]) {
            let at = view.as_ref().unwrap_or(ledger);
            let taken = headers.take().ok_or_else(odd)?;
            let way = self.way(&at.stand()?, taken)?.0;
            if way.is_empty() {
                break;
            }
            if now.is_some_and(|now| chain::outlived(old, step + 1, now)) {
                return Err(Error::other("this wallet was away for longer than it can go by the relays it knows"));
            }
            if let Some(end) = self.end {
                end.store(step, Relaxed);
            }
            view = Some(self.takes(at, way, &mut sees)?);
            let (Some(last), Some(at)) = (part, &view) else { break };
            let mut next = vec![];
            let from = Some((at.end.id, at.stand()?.number));
            self.back(from, last, most, |header| next.push(header))?.ok_or_else(odd)?;
            headers = Some(next);
        }
        Ok(view)
    }

    /// `ledger` after the blocks of the `way`, each told to `sees` once it is taken: a copy, and it stays as it is.
    fn takes(&mut self, ledger: &Ledger, way: Way, sees: &mut impl FnMut(&Ledger, &Digest)) -> io::Result<Ledger> {
        // What is looked for and what claims showed so far is in no copy's bytes.
        let mut view = ledger.copied().ok_or_else(odd)?;
        (view.sought, view.shown) = (ledger.sought.clone(), ledger.shown.clone());
        let mut asks: VecDeque<Digest> = way.iter().flat_map(|(id, mined)| mined.iter().chain([id]).copied()).collect();
        let mut here = VecDeque::new();
        for (id, mined) in way {
            while here.len() <= mined.len() {
                let answers = self.fetch(asks.iter().take(ASKED).map(|id| Message::GetBody(*id)).collect())?;
                if answers.is_empty() {
                    return Err(odd());
                }
                for answer in answers {
                    let block = body(answer)?;
                    if asks.pop_front() != Some(block.header.id()) {
                        return Err(odd());
                    }
                    here.push_back(block);
                }
            }
            let mined = here.drain(..mined.len()).collect();
            view.runs(here.pop_front().ok_or_else(odd)?, mined).ok_or_else(odd)?;
            sees(&view, &id);
            if let Some(reached) = self.reached {
                reached.store(view.end.height, Relaxed);
            }
        }
        Ok(view)
    }

    /// The blocks that run code from where a reader stands to the newest final one of a node it trusts, whose votes it
    /// does not check, each with the mined ones before it whose rewards come in with it: all by their IDs, the oldest
    /// first. For who shows the chain (`crates/explorer`); a wallet follows ([`Node::follow`]).
    ///
    /// # Errors
    /// If the stream fails, or the node's newest final block is an older one or of another chain.
    pub fn leads(&mut self, at: &Stand<'_>) -> io::Result<Vec<(Digest, Vec<Digest>)>> {
        let Some(Message::Final(proof)) = self.fetch(vec![Message::GetNewest])?.pop() else { return Ok(vec![]) };
        let mut back = vec![];
        self.back(Some((at.id, at.number)), proof.block, u64::MAX, |header| back.push(header))?.ok_or_else(odd)?;
        Ok(self.way(at, back)?.0)
    }

    /// How many blocks the node has final after the block `last`, the one before the `number`th, by the newest one's
    /// proof: what [`Node::behind`] answers once relays make the blocks. No signature is checked here: following does.
    /// `None` if it shows no such proof or says nothing of relays.
    ///
    /// # Errors
    /// If the stream fails.
    pub(crate) fn lacks(&mut self, last: Digest, number: u64) -> io::Result<Option<usize>> {
        let mut answers = self.fetch(vec![Message::GetNewest, Message::GetRelays])?.into_iter();
        let Some(Message::Final(proof)) = answers.next() else { return Ok(None) };
        let Some(notices) = self.said(answers.next()) else { return Ok(None) };
        self.hold(notices);
        let ahead = proof.after.0.checked_add(2).and_then(|next| next.checked_sub(number));
        Ok(ahead.filter(|ahead| *ahead > 0 || proof.block == last).and_then(|ahead| usize::try_from(ahead).ok()))
    }

    /// [`Node::back`], but of a long way the headers of the first part alone are kept, and of each later one its last
    /// block: a wallet that was away for months would else hold a header for each few seconds of them. None may be dated
    /// further past the last than one mined ahead of the clocks: every step up to it would be passed one by one.
    fn marked(&mut self, from: Option<(Digest, u64)>, last: Digest, most: u64) -> io::Result<Option<Back>> {
        let (mut back, mut far, apart) = (Back { first: vec![], parts: vec![], time: None }, false, self.apart);
        let whole = self.back(from, last, most, |header| {
            let last = *back.time.get_or_insert(header.time);
            far |= header.time > last.saturating_add(chain::FUTURE_LIMIT + chain::TARGET);
            if header.difficulty == 0 && back.first.len() >= apart {
                back.parts.push(back.first[0].id());
                back.first.clear();
            }
            back.first.push(header);
        })?;
        if far { Err(odd()) } else { Ok(whole.map(|()| back)) }
    }

    /// Tells `each` the headers of the blocks that run code, at most `most`, back from `last`, which is final: each
    /// names the final one before it. They go to a view's last block, given as `from` with the number of the next, or without one to
    /// where relays begin to make them. The first may name one before the view's last: that is a mined one too, and
    /// names the same, or it is the last before relays made them, which not every miner knew as final then. None if
    /// they pass under the view's last.
    fn back(
        &mut self,
        from: Option<(Digest, u64)>,
        last: Digest,
        most: u64,
        mut each: impl FnMut(Header),
    ) -> io::Result<Option<()>> {
        let (mut count, mut next, mut named) = (0, last, None);
        let first = from.is_none_or(|(_, number)| number == RELAYS_FROM);
        while from.is_none_or(|(end, _)| end != next) {
            let Some(Message::Ran(headers)) = self.fetch(vec![Message::GetRan(next)])?.pop() else { return Err(odd()) };
            if headers.is_empty() {
                let header = self.header(next);
                // One of the relays' own may have the step of the last mined one before them.
                let under = |header: &Header| header.difficulty > 0 && header.height < RELAYS_FROM;
                // The node has the block and not as final, or not at all.
                let lacks = count == 0 && header.as_ref().err().is_none_or(|e| e.kind() == ErrorKind::NotFound);
                return match header {
                    Ok(header) if under(&header) => Ok(first.then_some(())),
                    _ if lacks => Err(Error::new(ErrorKind::WouldBlock, BEHIND)),
                    header => Err(header.err().unwrap_or_else(odd)),
                };
            }
            for header in headers {
                if header.id() != next || count == most {
                    return Err(odd());
                }
                next = before(&header);
                let mined = header.difficulty > 0;
                if !mined && from.is_some_and(|(_, number)| header.nonce < number) {
                    return Ok(None);
                }
                each(header);
                count += 1;
                let Some((end, _)) = from else { continue };
                if next == end {
                    break;
                }
                if mined {
                    let named = match named {
                        Some(named) => named,
                        None => *named.insert(self.header(end).map(|end| before(&end))?),
                    };
                    if named == next {
                        return Ok(Some(()));
                    }
                }
            }
        }
        Ok(Some(()))
    }

    /// The way from the last block read to the first of `back`, the headers down to it ([`Node::back`]), and that
    /// one's step. Of the mined blocks between a final one and the next, if that is mined too, those with payments
    /// ran: all if the first is a mined one, and those that name it if it is a relay's (`forks`).
    fn way(&mut self, stand: &Stand<'_>, back: Vec<Header>) -> io::Result<(Way, u64)> {
        let (end, course) = (stand.id, stand.course);
        let step = course.step(back.first().map_or(stand.time, |last| last.time));
        // Each step up to a block's is passed one by one.
        if back.iter().any(|h| course.step(h.time) > step.saturating_add(AHEAD)) {
            return Err(odd());
        }
        let (mut way, mut waits, mut mined) = (vec![], VecDeque::new(), VecDeque::new());
        // A mined block that names no final one counts from no time at all (`forks`).
        let ((mut height, mut at), mut opens) = (course.mined(), HashMap::from([([0; 64], 0)]));
        let mut on_mined = back.last().is_some_and(|first| first.difficulty > 0) && self.header(end)?.difficulty > 0;
        // Those whose rewards still wait may lie before the last block read, if that is one of them.
        let mut past = !on_mined || at == end;
        for h in back.into_iter().rev() {
            let own = h.difficulty == 0;
            let to = if own { h.last } else { h.id() };
            while at != to {
                if mined.is_empty() {
                    let answer = self.fetch(vec![Message::GetHeaders(vec![at])])?.pop();
                    let Some(Message::Headers(headers)) = answer else { return Err(odd()) };
                    mined.extend(headers);
                }
                let next = |one: &Header| one.prev == at && one.height == height + 1;
                let one: Header = mined.pop_front().filter(next).ok_or_else(odd)?;
                (height, at) = (one.height, one.id());
                waits.push_back(at);
                let over = if own { waits.len() > TAKEN } else { one.height > h.height };
                if over {
                    return Err(odd());
                }
                if past && !own && (on_mined || one.last == h.last) {
                    let from = match opens.get(&one.last) {
                        Some(from) => *from,
                        None => *opens.entry(one.last).or_insert(turns::opens(Some(&self.header(one.last)?))),
                    };
                    if turns::kind(&one, from) == Kind::Back {
                        let mut comes: Vec<Digest> = waits.drain(..waits.len().min(TAKEN)).collect();
                        comes.pop_if(|id| *id == at);
                        way.push((at, comes));
                    }
                }
                past |= at == end;
            }
            if own {
                way.push((h.id(), waits.drain(..).collect()));
            }
            opens.insert(h.id(), turns::opens(Some(&h)));
            on_mined = !own;
        }
        Ok((way, step))
    }

    /// The header of the block `id`, by the block itself.
    fn header(&mut self, id: Digest) -> io::Result<Header> {
        let answer = self.fetch(vec![Message::GetBody(id)])?.pop().ok_or_else(odd)?;
        Some(body(answer)?.header).filter(|header| header.id() == id).ok_or_else(odd)
    }
}
