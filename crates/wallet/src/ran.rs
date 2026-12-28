//! The wallet's view of the chain once relays make the blocks (spec: "Relays make the blocks"), taken as a node's state
//! takes it (`state::State::relayed`): a height is a step of time, which passes with all that falls due in it, and a
//! block of it brings in the rewards of the mined blocks it names. Such a block has no work: the votes that made it
//! final stand for it, and the link to a node reads up to the last final one by its proof.

use crate::ledger::{chunk, chunked};
use crate::node::{ASKED, BEHIND, Reads, body};
use crate::public::{Came, came};
use crate::{Ledger, Node};
use chain::Header;
use coinbase::bonds::Step;
use hash::Digest;
use money::RELAYS_FROM;
use peer::{Final, Message};
use state::Block;
use std::collections::{HashMap, VecDeque};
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
}

impl Ran {
    pub(crate) fn encode(&self) -> Vec<u8> {
        let came: Vec<u8> = self.came.iter().flat_map(|step| step.to_le_bytes()).collect();
        let numbers = [self.number, self.told].map(u64::to_le_bytes);
        [numbers.as_flattened(), &chunk(&came), &self.course.encode()].concat()
    }

    pub(crate) fn decode(b: &mut &[u8]) -> Option<Ran> {
        let [number, told] = [tx::take(b)?, tx::take(b)?].map(|n| u64::from_le_bytes(*n));
        let (came, torn) = chunked(b)?.as_chunks();
        let came = came.iter().map(|step| u64::from_le_bytes(*step)).collect();
        torn.is_empty().then_some(Ran { number, told, came, course: Course::decode(b)? })
    }
}

impl Ledger {
    /// Relays make the blocks after the last one, whose `time` theirs are counted from.
    pub(crate) fn switch(&mut self, time: u64) {
        let (number, height) = (self.end.height, self.end.height.saturating_sub(1));
        let course = state::begins(Anchor { height, time }, self.end.id, &mut self.relays.bonds);
        let came = (number.saturating_sub(self.maturing.len() as u64)..number).collect();
        self.ran = Some(Ran { course, number, told: self.end.told(), came });
        self.end.height = height;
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
        let tree = h.tree;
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
    /// one.
    ///
    /// # Errors
    /// As [`Node::follow`]'s, but `ledger` is as it was and goes on by another node.
    pub(crate) fn goes_on(&mut self, ledger: &mut Ledger, now: u64) -> io::Result<Option<Zeroizing<Vec<u8>>>> {
        let number = ledger.ran.as_ref().map_or(0, |ran| ran.number);
        let read = self.newest().and_then(|proof| match proof {
            Some(proof) if proof.block == ledger.end.id => Ok(None),
            // The final block's number is one more than that of the one it comes after.
            Some(proof) if proof.after.0.saturating_add(2) >= number => self.runs_to(ledger, &proof, now),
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
        let far = chain::outlived((blocks.saturating_sub(1), start.time()), ledger.end().1.saturating_add(1), now);
        let halted = read.as_ref().is_err_and(|e| e.kind() == ErrorKind::Interrupted);
        if !halted && (far || !matches!(read, Ok(Some(_)))) {
            self.hashed(start, headers, now, work)?;
        }
        read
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
        let (way, step) = self.way(ledger, proof.block, most)?;
        if way.is_empty() {
            return Ok(None); // none of the relays' own is final yet
        }
        if chain::outlived((ledger.end.height, ledger.end.time()), step + 1, now) {
            return Err(Error::other("this wallet was away for longer than it can go by the relays it knows"));
        }
        if let Some(end) = self.end {
            end.store(step, Relaxed);
        }
        // On a copy: until the decision's own list is known, nothing of these blocks may show. What is looked for and
        // what claims showed so far is in no copy's bytes.
        let mut view = ledger.copied().ok_or_else(odd)?;
        (view.sought, view.shown) = (ledger.sought.clone(), ledger.shown.clone());
        let mut asks: VecDeque<Digest> = way.iter().flat_map(|(id, mined)| mined.iter().chain([id]).copied()).collect();
        let (mut here, mut shown) = (VecDeque::new(), proof.after.1 == ledger.end.id);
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
            shown |= id == proof.after.1 && enough(&view);
            if let Some(reached) = self.reached {
                reached.store(view.end.height, Relaxed);
            }
        }
        if !shown {
            return Err(odd());
        }
        *ledger = view;
        Ok(Some(ledger.encode()))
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

    /// The headers of the blocks that run code after the last of `ledger`, `most` of them, back from `last`, which is
    /// final: each names the final one before it. The first may name one before the ledger's last: that is a mined one
    /// too, and names the same, or it is the last before relays made them, which not every miner knew as final then.
    fn back(&mut self, ledger: &Ledger, last: Digest, most: u64) -> io::Result<Vec<Header>> {
        let ran = ledger.ran.as_ref().ok_or_else(odd)?;
        let (mut back, mut next, mut named) = (vec![], last, None);
        while next != ledger.end.id {
            let Some(Message::Ran(headers)) = self.fetch(vec![Message::GetRan(next)])?.pop() else { return Err(odd()) };
            if headers.is_empty() {
                let lower = ran.number == RELAYS_FROM && self.header(next)?.height < RELAYS_FROM;
                return if lower { Ok(back) } else { Err(odd()) };
            }
            for header in headers {
                if header.id() != next || back.len() as u64 == most {
                    return Err(odd());
                }
                next = before(&header);
                let mined = header.difficulty > 0;
                if !mined && header.nonce < ran.number {
                    return Err(Error::new(ErrorKind::WouldBlock, BEHIND));
                }
                back.push(header);
                if next == ledger.end.id {
                    break;
                }
                if mined {
                    let named = match named {
                        Some(named) => named,
                        None => *named.insert(self.header(ledger.end.id).map(|end| before(&end))?),
                    };
                    if named == next {
                        return Ok(back);
                    }
                }
            }
        }
        Ok(back)
    }

    /// The way from the last block of `ledger` to `last`, which is final, of `most` blocks, and that one's step. Of the
    /// mined blocks between a final one and the next, if that is mined too, those with payments ran: all if the first
    /// is a mined one, and those that name it if it is a relay's (`forks`).
    fn way(&mut self, ledger: &Ledger, last: Digest, most: u64) -> io::Result<(Way, u64)> {
        let (back, end) = (self.back(ledger, last, most)?, ledger.end.id);
        let course = &ledger.ran.as_ref().ok_or_else(odd)?.course;
        let step = back.first().map_or(ledger.end.height, |last| course.step(last.time));
        // Each step up to a block's is passed one by one.
        if back.iter().any(|h| course.step(h.time) > step.saturating_add(AHEAD)) {
            return Err(odd());
        }
        let (mut way, mut waits, mut mined) = (vec![], VecDeque::new(), VecDeque::new());
        // A mined block that names no final one counts from no time at all (`forks`).
        let ((mut height, mut at), mut times) =
            (course.mined(), HashMap::from([(end, ledger.end.time()), ([0; 64], 0)]));
        let mut on_mined = back.last().is_some_and(|first| first.difficulty > 0) && self.header(end)?.difficulty > 0;
        // Those whose rewards still wait may lie before the ledger's last, if that is one of them.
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
                    let time = match times.get(&one.last) {
                        Some(time) => *time,
                        None => *times.entry(one.last).or_insert(self.header(one.last)?.time),
                    };
                    if turns::kind(&one, time) == Kind::Back {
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
            times.insert(h.id(), h.time);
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
