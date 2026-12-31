//! Final blocks in the node (spec: "Network", final blocks): the relays' votes that come and go, what the clock
//! brings to the decision that runs (`votes`), and what a final block changes here. The chain keeps to it
//! (`Forks::finish`), every peer that speaks of votes is told its proof, and the next decision is named.

use crate::chained::Chain;
use crate::made::{Making, lately};
use crate::peers::host;
use crate::votes::{self, Heard, Out, Proved as Shown, Voting};
use crate::{FORGED, Known, Node, hex, lock, random};
use finality::{Decision, Id, Judge};
use forks::{Finished, Forks, Refused};
use hash::Digest;
use keys::{T_KEY, T_SIGNATURE};
use money::RELAYS_FROM;
use peer::{Final, Message, Peer, Vote};
use std::io;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};
use tx::Proved;

/// The height from which relays vote. Where none is set, or one too far on, the tests have one of their own, and no
/// header there names a final block.
pub(crate) const FROM: u64 =
    if cfg!(test) && !cfg!(feature = "test-network") { money::MATURITY + 40 } else { money::VOTES_FROM };
/// Never so early that a branch from the difficulty's ramp can still be shown to a relay: headers cost next to nothing
/// there, and shown ones keep a relay that lost its votes silent (`Peer::shows`).
const _: () = assert!(
    cfg!(feature = "test-network") || money::VOTES_FROM > chain::ANCHOR + forks::DEEPEST,
    "votes begin at 577 or later"
);
/// `money::BACK`, fewer in the tests of this crate.
pub(crate) const BACK: u64 = if cfg!(test) { 10 } else { money::BACK };
const _: () = assert!(cfg!(feature = "test-network") || money::BACK == forks::DEEPEST);
/// The block the first decision a node knows is named by, and its ID where the release says it: the final block the
/// release names, or before one does the block `BACK` under the height votes begin at. To one since relays make the
/// blocks a node goes from its last final block (`behind`).
const FIRST: (u64, Option<Digest>) = match chain::CHECKPOINT {
    Some((height, ..)) if height < FROM => (FROM.saturating_sub(BACK), None),
    Some((height, id, _)) if height < RELAYS_FROM => (height, Some(id)),
    _ => (FROM.saturating_sub(BACK), None),
};

/// Between the beginnings of two walks back through one peer's final blocks. All behind one shared address have one
/// together: another peer on their chain shows this node the same split.
const PARTED: Duration = Duration::from_secs(3_600);

/// A walk back through a peer's final blocks, to where they part from this node's.
pub(crate) struct Walk {
    /// The block whose proof the peer was asked for last, none once the walk is over.
    asked: Option<Digest>,
    /// How many proofs it was asked for.
    times: usize,
    began: Instant,
}

/// What the votes ask of this node: its chain, what it knows of the relays' blocks, its clock, its key as a relay, and
/// the relays' keys their votes are checked by.
pub(crate) struct Here<'a> {
    pub(crate) forks: &'a Forks,
    making: &'a Mutex<Making>,
    pub(crate) now: u64,
    identity: &'a keys::Identity,
    known: &'a Mutex<Vec<Known>>,
}

impl Here<'_> {
    /// Whether the active chain's mined block `id` has another on it. One since relays make the blocks counts only once
    /// this node's own last final block is old enough (`turns::opens`), whichever its miner names.
    fn grown(&self, id: &Id) -> bool {
        let opens = turns::opens(self.forks.last().and_then(|last| self.forks.header(&last.at.1)).as_ref());
        self.forks.header(id).filter(|header| header.difficulty > 0).is_some_and(|header| {
            header.height + 1 < self.forks.mined() && (header.height < RELAYS_FROM || self.now >= opens)
        })
    }
}

impl Judge for Here<'_> {
    fn fresh(&self, block: &Id, round: u32) -> bool {
        let mined = self.forks.header(block).is_some_and(|header| header.difficulty > 0);
        if !mined {
            return lock(self.making).fresh(block, self.forks, self.now, round);
        }
        let on = self.forks.number(block).is_some_and(|number| on(self.forks, block, number));
        self.forks.good(block) && on && self.grown(block)
    }
}

impl votes::Chain for Here<'_> {
    /// One this node refuses unjudged is as one that has not come: what it says of that goes by the same rules.
    fn known(&self, block: &Id) -> bool {
        let mined = || self.forks.header(block).is_some_and(|header| header.difficulty > 0);
        !self.forks.refuses(block) && (lock(self.making).known(block) || mined() && self.forks.judged(block))
    }

    fn proposal(&self, round: u32) -> Option<Id> {
        let above = |number: &u64| self.forks.last().is_none_or(|last| *number > last.at.0);
        let numbers = (FROM..=top(self.forks)).rev().take_while(above);
        let mut above = numbers.filter_map(|number| self.forks.at(usize::try_from(number).ok()?));
        above.find(|id| self.grown(id)).or_else(|| lock(self.making).proposal(self.forks, self.now, round))
    }

    fn sign(&self, vote: &Digest) -> Option<[u8; T_SIGNATURE]> {
        Some(self.identity.vote(vote, *random().ok()?))
    }

    fn key(&self, relay: &[u8; 32]) -> Option<Box<[u8; T_KEY]>> {
        if *relay == keys::node_name(self.identity.key()) {
            return Some(Box::new(*self.identity.key()));
        }
        lock(self.known).iter().find(|(name, _)| name == relay).map(|(_, key)| key.clone())
    }

    fn punished(&self, after: u64) -> bool {
        let state = self.forks.state();
        state.voted(after).is_none_or(|step| coinbase::bonds::may(step, state.height()))
    }
}

/// The latest time of a day of the active chain's last blocks: a header's may be before that of the one before it.
pub(crate) fn latest(forks: &Forks) -> u64 {
    let days = (0..=top(forks)).rev().take(288).filter_map(|at| forks.at(usize::try_from(at).ok()?));
    days.filter_map(|id| forks.header(&id)).map(|header| header.time).max().unwrap_or(0)
}

/// The number of the active chain's last block: its height, until relays make the blocks.
fn top(forks: &Forks) -> u64 {
    forks.number(&forks.state().tip()).unwrap_or(0)
}

/// Whether the block `id` is the active chain's `number`th.
fn on(forks: &Forks, id: &Digest, number: u64) -> bool {
    usize::try_from(number).ok().and_then(|number| forks.at(number)) == Some(*id)
}

/// What a block mined on the mined chain of `forks` names as the last final block: the newest this node knows on its
/// chain, unless the last mined one names a higher one, for none names a lower block than the one before it. Zeros
/// below the height relays vote from. One final here without a proof is named only since relays make the blocks: the
/// release's, which others have proven.
pub(crate) fn names(forks: &Forks) -> Digest {
    let state = forks.state();
    if state.height() < money::VOTES_FROM {
        return [0; 64];
    }
    let tip = forks.mined_tip().and_then(|tip| forks.header(&tip)).map_or([0; 64], |tip| tip.last);
    let named = forks.number(&tip);
    let shown = |last: &&forks::Last| !last.proof.is_empty() || money::relays_make(last.at.0);
    let last = forks.last().filter(shown).map(|last| last.at);
    match last {
        Some((number, id)) if on(forks, &id, number) && named.is_none_or(|named| number >= named) => id,
        _ => tip,
    }
}

/// The line of [`Node::keeps`]: `blocks` is how many of this node's own the final one would have it give up.
pub(crate) fn stays(block: &Id, blocks: Option<u64>, how: &Result<Finished, Refused>) -> String {
    let why = match how {
        Err(e) => format!("It breaks a rule here ({e:?}): look for a newer release."),
        Ok(_) => format!(
            "To take it, this node would give up the last {} blocks of its own chain, more than it gives up by itself. To \
             stay, do nothing. To follow the relays, stop the node, move its chain out of its folder and start it again: \
             docs/running.md, \"When the relays are on another chain\".",
            blocks.unwrap_or(0)
        ),
    };
    format!("the relays voted block {} final, but this node keeps its own chain and votes no more. {why}", hex(block))
}

/// What a node says once its chain goes past the `height` of the release's block, `id`, without it.
fn strays(height: u64, id: &Id) -> String {
    format!(
        "this node's chain goes past height {height} without the block its release names there, {}: that chain is not \
         the network's. The node takes no block, vote or proof further on it and mines no more. It goes over to the \
         release's chain once a peer has that, but not from a final block of another: then stop the node, move its \
         chain out of its folder and start it again: docs/running.md, \"When the relays are on another chain\".",
        hex(id)
    )
}

/// The votes of the node whose directory is `dir` and whose chain is `forks`, with the proof of its last final block.
/// Where the chain has that block without it, the votes' folder may have it, a relay's always: it was checked as it
/// came, and lies there after its hash, so one that a cut-off broke off is not read.
pub(crate) fn voting(dir: &Path, forks: &mut Forks, zero: Id) -> Voting {
    let mut votes = Voting::open(dir, zero, latest(forks));
    let own = |last: &forks::Last| Some((last.at, votes.proof_of(&last.at.1)?.encode()));
    if let Some(newest) = proof(forks) {
        votes.knows(newest);
    } else if let Some((at, own)) = forks.last().and_then(own) {
        forks.regains(at, &own);
    }
    votes
}

/// The proof of the last final block as `forks` keeps it: none for the one that names the first decision.
fn proof(forks: &Forks) -> Option<Final> {
    Final::decode(&forks.last()?.proof)
}

/// The last final block if a relay made it and its proof is not here.
pub(crate) fn unshown(forks: &Forks, votes: &Voting) -> Option<Id> {
    let last = forks.last().filter(|last| money::relays_make(last.at.0) && last.proof.is_empty())?;
    votes.proof_of(&last.at.1).is_none().then_some(last.at.1)
}

/// The proof of the block that became final here after the block `after`, if it is kept.
fn has(forks: &Forks, votes: &Voting, after: &Digest) -> Option<Final> {
    votes.proof(after).cloned().or_else(|| proof(forks).filter(|proof| proof.after.1 == *after))
}

/// What goes to the peers that speak of votes: a message's bytes, and the peer it came from, which is not sent it.
type Sends = Vec<(Option<SocketAddr>, Vec<u8>)>;

impl<W: Fn(&[u8; 32], &[u8]) -> [u8; 32] + Sync, P: Fn(Proved<'_>) -> bool + Sync> Node<W, P> {
    /// What the votes ask of this node, its chain being `forks`.
    pub(crate) fn here<'a>(&'a self, forks: &'a Forks) -> Here<'a> {
        Here { forks, making: &self.making, now: self.now(), identity: &self.identity, known: &self.known }
    }

    /// The votes' turn, some times a second: names the decision when the chain's last final block is another, tries
    /// again to mark a block proven final that was not here, lets the time come, and does what the votes came to.
    /// A peer that arrived since is sent the newest proof and what this node's decision rests on.
    pub(crate) fn decided(&self) {
        let catching = lock(&self.votes).catching_up();
        let caught = catching && self.synced();
        let mut forks = self.chain();
        if caught {
            lock(&self.votes).caught_up(latest(&forks));
        }
        self.watches(&forks);
        if forks.state().height() < FROM {
            return;
        }
        let mut votes = lock(&self.votes);
        let mut sends = self.named(&mut forks, &mut votes);
        if self.outlasted(&forks) {
            return;
        }
        let mut changed = false;
        // Not one said to be left to the operator: it would be fetched and refused again and again.
        let left = *lock(&self.unmarked);
        let due = |proof: &&Final| proof.after == votes.after() && Some(proof.block) != left;
        if let Some(proof) = votes.newest().filter(due).cloned() {
            changed = self.marks(&mut forks, &mut votes, &proof, None, &mut sends) == Some(true);
            sends.extend(self.named(&mut forks, &mut votes));
        }
        votes.tick(&self.here(&forks), Instant::now());
        lock(&self.making).follows(None, &votes);
        let arrived: Vec<SocketAddr> = lock(&self.voting)
            .iter_mut()
            .filter_map(|(at, greeted)| (!std::mem::replace(greeted, true)).then_some(*at))
            .collect();
        let mut greeting = vec![];
        if !arrived.is_empty() {
            let newest = votes.newest().cloned().or_else(|| proof(&forks));
            let split = votes.split().into_iter().flatten().cloned();
            greeting.extend(newest.into_iter().chain(split).map(|proof| Message::Final(Box::new(proof)).encode()));
            let lacks = unshown(&forks, &votes).filter(|_| self.relay.is_some());
            greeting.extend(lacks.map(|block| Message::GetProof(block).encode()));
            greeting.extend(votes.rests().into_iter().map(|vote| Message::Vote(Box::new(vote)).encode()));
        }
        self.votes_came(forks, votes, None, sends, changed);
        for bytes in &greeting {
            self.send(|to| arrived.contains(to), bytes);
        }
        // A vote the peer itself signed as a relay: its file may be an old copy, and one is enough to show it.
        for at in arrived {
            let name = lock(&self.who).iter().find(|(peer, _)| *peer == at).map(|(_, name)| *name);
            if let Some(vote) = name.and_then(|name| lock(&self.votes).of(&name)) {
                self.send(|to| *to == at, &Message::Vote(Box::new(vote)).encode());
            }
        }
    }

    /// Takes what the peer at `at` says of final blocks: a vote, a proof, or that it asks for one.
    ///
    /// # Errors
    /// If a signature in it is not its relay's.
    pub(crate) fn final_said(&self, at: SocketAddr, peer: &mut Peer, message: Message) -> io::Result<()> {
        match message {
            Message::Vote(vote) => self.voted(*vote, at)?,
            Message::GetFinal(after) => {
                let forks = self.chain();
                let kept = has(&forks, &lock(&self.votes), &after);
                drop(forks);
                self.gives(kept, at);
            }
            Message::GetProof(block) => {
                let kept = lock(&self.votes).proof_of(&block).cloned();
                self.gives(kept, at);
            }
            Message::Final(proof) => {
                self.proves(&proof, at)?;
                self.wants(at);
                // Its block may not be here, on a chain lighter than this node's: this peer has it.
                if let Some(asks) = peer.fetches(&self.chain()) {
                    self.send(|to| *to == at, &asks.encode());
                }
            }
            _ => {}
        }
        self.resumes(at, peer);
        Ok(())
    }

    /// Takes a relay's vote from the peer at `from`: one new here goes on to every other peer that speaks of votes.
    /// One not taken is no fault of the peer's, for it may be of a decision this node is not at.
    ///
    /// # Errors
    /// If the signature is not the relay's: no honest node passes one on.
    fn voted(&self, vote: Vote, from: SocketAddr) -> io::Result<()> {
        let mut forks = self.chain();
        if forks.state().height() < FROM {
            return Ok(());
        }
        let mut votes = lock(&self.votes);
        let mut sends = self.named(&mut forks, &mut votes);
        if self.outlasted(&forks) {
            return Ok(());
        }
        if self.passes(&forks, &vote) {
            return Ok(());
        }
        let heard = votes.hears(&vote, &self.here(&forks), Instant::now());
        let runs = (votes.after().0, votes.decision().map_or(0, Decision::round));
        let signed = heard != Heard::Forged && self.times(&vote, heard, runs, &self.here(&forks));
        if heard == Heard::New {
            if forks.state().course().is_some() {
                lock(&self.making).hears(&vote, Some(from), &votes);
            }
            sends.push((Some(from), Message::Vote(Box::new(vote)).encode()));
        }
        self.votes_came(forks, votes, Some(from), sends, false);
        if signed { Ok(()) } else { Err(self.blame(from, FORGED)) }
    }

    /// Takes a final block's proof from the peer at `from`. One of a decision after this node's is taken if the
    /// block that names it is on this node's chain above its last final block and relays it knows signed it
    /// (`Voting::skips`); if not, the peer is asked for the proof of this node's decision. One that says another block
    /// is final where this node has its own is kept beside that, and every peer is sent both.
    ///
    /// # Errors
    /// If a signature in it is not its relay's.
    pub(crate) fn proves(&self, proof: &Final, from: SocketAddr) -> io::Result<()> {
        let mut forks = self.chain();
        if forks.state().height() < FROM {
            return Ok(());
        }
        let mut votes = lock(&self.votes);
        let mut sends = self.named(&mut forks, &mut votes);
        if self.outlasted(&forks) {
            return Ok(());
        }
        let here = self.here(&forks);
        let mut asks = None;
        let mut shown = votes.proved(proof, &here);
        if shown == Shown::Ahead {
            let named = &proof.after.1;
            let number = forks.number(named).filter(|number| on(&forks, named, *number) && forks.good(named));
            let ours = number.and_then(|_| forks.header(named));
            let list = ours.zip(forks.voters(named, BACK));
            shown = list.map_or(shown, |(header, list)| votes.skips(proof, header.time, self.now(), list, &here));
            if matches!(shown, Shown::Ahead | Shown::Dropped) {
                match self.falls_behind(&forks, proof, from, &here) {
                    Ok(message) => asks = message.map(|asks| asks.encode()),
                    Err(forged) => shown = forged,
                }
            }
        } else if shown == Shown::Dropped
            && let Some(list) = forks.voters(&proof.after.1, BACK)
        {
            let own = has(&forks, &votes, &proof.after.1);
            if own.is_none() && unshown(&forks, &votes) == Some(proof.block) {
                shown = votes.regains(proof, &list, &here);
                if shown == Shown::Final
                    && let Some(number) = forks.number(&proof.block)
                {
                    forks.regains((number, proof.block), &proof.encode());
                }
            } else if let Some(own) = own {
                shown = votes.splits(&own, proof, &list, &here);
                if shown == Shown::Final {
                    eprintln!("two blocks are final after the one at {}: this node keeps to its own", proof.after.0);
                    sends.push((Some(from), Message::Final(Box::new(proof.clone())).encode()));
                    sends.push((None, Message::Final(Box::new(own)).encode()));
                }
            }
        }
        let further = self.parts(&forks, proof, from).map(|block| Message::GetProof(block).encode());
        self.votes_came(forks, votes, Some(from), sends, false);
        for asks in asks.iter().chain(&further) {
            self.send(|to| *to == from, asks);
        }
        if shown == Shown::Forged { Err(self.blame(from, FORGED)) } else { Ok(()) }
    }

    /// What to ask the peer at `from` after its `proof`. If the block that names its decision is not this node's at that
    /// height, the two went on apart: then for the proof of that block, and so back, one at a time, to the decision
    /// where they parted, whose two proofs show who signed both. No further than a node keeps them, and once in
    /// `PARTED` for a machine, however many links it opens: only the last is checked, for the relays of the others' chain are not known here.
    /// A node that is only behind has no block at that height.
    pub(crate) fn parts(&self, forks: &Forks, proof: &Final, from: SocketAddr) -> Option<Id> {
        let (number, named) = &proof.after;
        let other = *number <= top(forks) && !on(forks, named, *number);
        let (host, mut parted) = (host(from.ip()), lock(&self.parted));
        parted.retain(|(_, walk)| walk.began.elapsed() <= PARTED);
        let at = parted.iter().position(|(peer, _)| *peer == host);
        if other && at.is_none() {
            parted.push((host, Walk { asked: Some(*named), times: 1, began: Instant::now() }));
            return Some(*named);
        }
        let walk = &mut parted[at?].1;
        if walk.asked != Some(proof.block) {
            return None;
        }
        if other {
            walk.asked = (walk.times < votes::PROOFS).then_some(*named);
            walk.times += 1;
            return walk.asked;
        }
        walk.asked = None;
        None
    }

    /// Sends the peer at `to` the proof it asked for, if it is here.
    fn gives(&self, proof: Option<Final>, to: SocketAddr) {
        if let Some(proof) = proof {
            self.send(|peer| *peer == to, &Message::Final(Box::new(proof)).encode());
        }
    }

    /// Notes the highest block a peer's `message` shows by its work, if this relay cannot know what it signed: whether
    /// a block it takes has others on it already is this node's to know, whichever peer brings it.
    pub(crate) fn votes_shown(&self, peer: &Peer, message: &Message) {
        if !lock(&self.votes).unsure() {
            return;
        }
        let shown = peer.shows(message, &self.chain(), self.now());
        let works = |asked: &peer::Asked| chain::meets(&self.remembered(&asked.key, &asked.bytes), asked.difficulty);
        let shown = shown.iter().take_while(|(_, asked)| asked.as_ref().is_none_or(works));
        if let Some((height, _)) = shown.last() {
            lock(&self.votes).shows(*height);
        }
    }

    /// Notes that the peer at `at` speaks of votes: at the votes' next turn it is sent the newest proof and what
    /// this node's decision rests on.
    pub(crate) fn votes_with(&self, at: SocketAddr) {
        lock(&self.voting).push((at, false));
    }

    /// The highest block this relay voted for since it started and the newest final block it knows, as heights:
    /// none before its first vote.
    #[must_use]
    pub fn votes(&self) -> Option<(u64, u64)> {
        let forks = self.chain();
        let voted = lock(&self.votes).voted()?;
        let last = proof(&forks).and(forks.last()).and_then(|last| forks.step(&last.at.1));
        Some((forks.step(&voted)?, last.unwrap_or(0)))
    }

    /// Whether this node's last final block is so old that nothing its relays sign says any more which chain is the
    /// network's: then it takes no vote and no proof, and goes on by the final block its release names, or says in the
    /// log once that it takes a newer one (`FIRST`, `Node::goes_to`). It takes none either once its chain goes past the
    /// release's block without it, whoever signs there, and says that once.
    fn outlasted(&self, forks: &Forks) -> bool {
        if let Some((height, id)) = forks.release().filter(|_| forks.astray().is_some()) {
            if !self.strayed.swap(true, Relaxed) {
                eprintln!("{}", strays(height, &id));
            }
            return true;
        }
        let blocks = forks.state().height();
        let at = |id| Some((forks.step(id)?, forks.header(id)?.time));
        let old = |id| at(id).is_some_and(|at| chain::outlived(at, blocks, self.now()));
        let Some(last) = forks.last().filter(|last| old(&last.at.1)) else { return false };
        if Self::goes_to(forks).is_none() && lock(&self.unmarked).replace(last.at.1) != Some(last.at.1) {
            let height = last.at.0;
            eprintln!(
                "the last final block here, {height}, is too old to go on from by votes: a newer release names a later one"
            );
        }
        true
    }

    /// Names the decision that runs by the chain's last final block; before any is final by the block every node has
    /// alike (`FIRST`), and by the one the release names where that is a later one: the chain then keeps to it as to
    /// one the votes made final. Returns the votes kept for it that are new
    /// now.
    pub(crate) fn named(&self, forks: &mut Forks, votes: &mut Voting) -> Sends {
        let (height, named) = FIRST;
        if forks.last().is_none_or(|last| last.at.0 < height)
            && let Some(first) = usize::try_from(height).ok().and_then(|height| forks.at(height))
            && named.is_none_or(|named| named == first)
            && let Err(e) = forks.finish(&first, &[], BACK, self.now(), |asked| self.proven(asked))
        {
            eprintln!("the block votes on final blocks begin with cannot be kept: {e:?}");
        }
        let newer = |after: (u64, Id)| after.0 > votes.after().0 || votes.after().1 == [0; 64];
        let Some(last) = forks.last().filter(|last| newer(last.at)) else { return vec![] };
        let Some(header) = forks.header(&last.at.1) else { return vec![] };
        let kept = votes.decide(last.at, header.time, self.now(), last.voters.clone());
        if !self.among(forks) {
            votes.abstains();
        }
        if forks.state().course().is_some() {
            let slow = lately(forks, |id| Some(votes.proof_of(id)?.round));
            lock(&self.making).begins(last.at.0, slow);
        }
        let here = self.here(forks);
        let kept = kept.into_iter().filter(|vote| !self.passes(forks, vote));
        let new = kept.filter(|vote| votes.hears(vote, &here, Instant::now()) == Heard::New);
        let new: Vec<Vote> = new.collect();
        for vote in &new {
            lock(&self.making).hears(vote, None, votes);
        }
        new.into_iter().map(|vote| (None, Message::Vote(Box::new(vote)).encode())).collect()
    }

    /// Marks the block of `proof` final on the chain and has every peer told but the one it came from. Returns
    /// whether the active chain changed for it, or none if it was not marked. A block that is not here yet is tried
    /// again as blocks come. One whose chain this node does not take by itself, or that breaks a rule here, is said
    /// in the log once ([`Node::keeps`]), and this node votes no more until its operator has decided.
    fn marks(
        &self,
        forks: &mut Forks,
        votes: &mut Voting,
        proof: &Final,
        from: Option<SocketAddr>,
        sends: &mut Sends,
    ) -> Option<bool> {
        let mined = forks.mined_tip();
        // A relay has the proof on the disk before the file `final` names its block, and before it signs in the next
        // decision: where that fails, that file has it.
        let filed = self.relay.is_none() || votes.holds(proof.clone());
        forks.marks_alone(filed);
        // It may lie here without its payments' proofs, from a way this node was on ([`Node::catches_up`]).
        let made = forks.header(&proof.block).filter(|header| header.difficulty == 0).map(|header| header.time);
        if made.is_some_and(|made| lock(&self.away).missed(made)) {
            forks.trusts(proof.block);
        }
        let marked = forks.finish(&proof.block, &proof.encode(), BACK, self.now(), |asked| self.proven(asked));
        match marked {
            Ok(Finished::Final(changed)) => {
                if changed {
                    self.settled(forks);
                }
                // A relay's block is new by its own time; mined ones that came with a final one may be old.
                if forks.mined_tip() != mined {
                    votes.moved(forks.mined() - 1, false, self.now());
                }
                sends.push((from, Message::Final(Box::new(proof.clone())).encode()));
                Some(changed)
            }
            Ok(Finished::Not) => None,
            how => {
                self.keeps(forks, &proof.block, &how);
                None
            }
        }
    }

    /// Says in the log, once, that this node keeps its chain though the relays voted `block` final, `how` being why it
    /// is not taken here. Of a chain without the release's block [`Node::outlasted`] says more.
    pub(crate) fn keeps(&self, forks: &Forks, block: &Id, how: &Result<Finished, Refused>) {
        if *how != Err(Refused::Astray) && lock(&self.unmarked).replace(*block) != Some(*block) {
            eprintln!("{}", stays(block, forks.against(block), how));
        }
    }

    /// Whether this node keeps a chain that a final block leaves further back than a node goes by itself.
    pub(crate) fn holds_back(&self, forks: &Forks) -> bool {
        let left = *lock(&self.unmarked);
        left.and_then(|block| forks.against(&block)).is_some_and(|blocks| blocks > forks::DEEPEST)
    }

    /// Does what the votes came to, then lets the chain and the votes go and sends: this relay's own votes and the
    /// proofs of final blocks to every peer that speaks of votes, and the chain's new last block to all if a final
    /// block changed it (`changed`). A peer that brought a proof is asked for the next, so a node that was away is
    /// told one at a time.
    fn votes_came(
        &self,
        mut forks: Chain<'_>,
        mut votes: MutexGuard<'_, Voting>,
        from: Option<SocketAddr>,
        mut sends: Sends,
        mut changed: bool,
    ) {
        let mut marked = false;
        loop {
            let out = votes.out();
            if out.is_empty() {
                break;
            }
            for out in out {
                match out {
                    Out::Say(vote) => {
                        let made = self.proposes(&mut forks, &vote);
                        sends.push((None, Message::Vote(Box::new(vote)).encode()));
                        sends.extend(made.map(|made| (None, made.encode())));
                    }
                    // A proposal handed on again goes without its block: who lacks that asks for it.
                    Out::Again(vote) => sends.push((None, Message::Vote(Box::new(vote)).encode())),
                    Out::Wrong(wrong) => {
                        let mut wrongs = lock(&self.wrongs);
                        if !wrongs.iter().any(|known| known.name() == wrong.name()) {
                            wrongs.push(wrong);
                        }
                    }
                    Out::Final(proof) => {
                        let moved = self.marks(&mut forks, &mut votes, &proof, from, &mut sends);
                        (marked, changed) = (marked || moved.is_some(), changed || moved == Some(true));
                        sends.extend(self.named(&mut forks, &mut votes));
                    }
                }
            }
        }
        let asks = from.filter(|_| marked).map(|from| (from, Message::GetFinal(votes.after().1).encode()));
        let tip = if changed { peer::tip(&forks) } else { None };
        drop((votes, forks));
        let reads = |to: &SocketAddr| lock(&self.voting).iter().any(|(peer, _)| peer == to);
        for (but, bytes) in sends {
            self.send(|to| Some(*to) != but && reads(to), &bytes);
        }
        if let Some((from, bytes)) = asks {
            self.send(|to| *to == from, &bytes);
        }
        if let Some(tip) = tip {
            self.save_due();
            self.tell(None, &tip.encode());
        }
    }
}
