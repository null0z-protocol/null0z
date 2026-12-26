//! Relays make mined blocks final (spec: "Network", final blocks): one decision after another, each named by the
//! last final block and voted on by the relays bonded at it. This is one node's part in the decision that runs: the
//! votes it takes, what it says if it is one of the relays, the proof it makes of the block that becomes final, and
//! what a relay writes down before it sends a vote.
//!
//! The rules of a decision are `finality`'s. What needs a clock, a key or a file is here.

use coinbase::wrong::{Proof, Votes, Wrong};
use finality::{Act, Decision, Id, Judge, Message, Said, Step};
use forks::Voters;
use hash::Digest;
use keys::{T_KEY, T_SIGNATURE};
use peer::{Final, Signed, Vote};
use std::cmp::Reverse;
use std::collections::{BTreeSet, HashMap, VecDeque};
use std::fs::File;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// The wait for a proposal and for each kind of vote in a decision's first round, what each later round adds, and the
/// longest a wait gets.
const PROPOSAL: Duration = Duration::from_millis(if cfg!(test) { 400 } else { 4_000 });
const VOTE: Duration = Duration::from_millis(if cfg!(test) { 200 } else { 2_000 });
const MORE: Duration = Duration::from_millis(if cfg!(test) { 200 } else { 2_000 });
const LONGEST: Duration = Duration::from_secs(if cfg!(test) { 6 } else { 60 });
/// Votes kept of one other relay beside those the decision rests on: in the decision that runs, as many of rounds beyond
/// the next, and of decisions after it.
const EACH: usize = 64;
const AHEAD: usize = 16;
/// Seconds after a clock's time that a block known by then may be dated at most: as far as a block's time may run ahead
/// of a clock, and a block's time more, in which a node that starts is shown the chains of its peers.
const LATER: u64 = chain::FUTURE_LIMIT + chain::TARGET;
/// Final blocks whose proofs are kept for a node that asks: as far back as a node goes by itself.
pub const PROOFS: usize = 288;
/// Bytes of them at most, though the newest always is.
const PROVEN: usize = 100_000_000;
/// The most signatures of a proof that one message between nodes carries, beside what the proof says: 12,878.
const SIGNED: usize = (link::MOST - 1 - 148) / size_of::<[u8; 32 + T_SIGNATURE]>();
/// Bytes of the proofs kept two by two, though the first two always are: who has two thirds could sign a second proof
/// for every block a node still knows the relays of.
const PAIRS: usize = 10_000_000;

/// What the votes ask of the node they run in.
pub trait Chain: Judge {
    /// Whether the block is here and checked, so that `fresh` has its answer.
    fn known(&self, block: &Id) -> bool;
    /// The block a relay proposes: the highest of the active chain with a block on it, at the height votes begin at
    /// or above, and above the last final block. None while there is none.
    fn proposal(&self) -> Option<Id>;
    /// This relay's signature over the hash of a vote, or none if there is no randomness to sign with.
    fn sign(&self, vote: &Digest) -> Option<[u8; T_SIGNATURE]>;
    /// The lasting key of the relay with this name, if its notice came.
    fn key(&self, relay: &[u8; 32]) -> Option<Box<[u8; T_KEY]>>;
}

/// What became of a vote that came.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Heard {
    /// Taken, and new here: it goes on to the other peers.
    New,
    /// Of a decision after this one: kept until this node is there.
    Kept,
    /// Not taken: of a decision gone by, of no relay of this one, held already, more than is kept of a relay, or with
    /// no key here to check it by.
    Dropped,
    /// Its signature is not the relay's: no honest node passes one on.
    Forged,
}

/// What became of a final block's proof that came.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Proved {
    /// It holds: the block is final.
    Final,
    /// Of a decision after this one: the proof of this one is to be asked for.
    Ahead,
    /// Of a decision gone by or one already over, too few of its relays for it, or no key here to check one by.
    Dropped,
    /// A signature in it is not its relay's: no honest node passes one on.
    Forged,
}

/// What the node is to do with what the votes came to.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Out {
    /// This relay's own vote, for every peer.
    Say(Vote),
    /// A block is final by this proof. The node marks it, fetching it first if it is not here, and then names the
    /// next decision ([`Voting::decide`]).
    Final(Final),
    /// A relay signed two votes that no honest one signs both: for a miner's next block.
    Wrong(Wrong),
}

/// One node's part in the decisions.
#[expect(clippy::struct_excessive_bools, reason = "four things that are so or not, each apart from the others")]
pub struct Voting {
    /// This relay's name, if the node is a relay.
    me: Option<[u8; 32]>,
    /// The last final block, which names the decision: its height and ID.
    after: (u64, Id),
    /// The relays of the decision.
    list: Voters,
    /// The decision, once it has begun: with a block that may be proposed, or with a vote.
    decision: Option<Decision>,
    /// Whether this relay signs in it.
    voter: bool,
    /// The votes taken in it.
    taken: Vec<Vote>,
    /// Proposals whose block is not here yet, each with its voter's place on the list.
    waiting: Vec<(usize, Message)>,
    /// Whether votes were taken since all were last handed to the decision together.
    fresh: bool,
    /// Whether this relay has the turn and had no block to propose.
    proposing: bool,
    /// The waits begun, and when each is over.
    waits: Vec<(Instant, u32, Step)>,
    /// The relays shown to have signed twice in this decision: each is shown once.
    wrong: Vec<[u8; 32]>,
    /// The proof of the block this decision made final, until the next is named.
    done: Option<Final>,
    /// Votes of decisions after this one.
    ahead: Vec<Vote>,
    /// The proofs of the last final blocks, the newest last.
    proofs: VecDeque<Final>,
    /// Two proofs each that different blocks are final after the same one: this node's, and one that came.
    splits: Vec<[Final; 2]>,
    /// Of the relays that signed both of two such, what shows it, until its key is known here.
    owed: Vec<([u8; 32], Votes)>,
    /// The relays shown by two votes, the last each, as the file has them: a stop may come before a block takes one.
    wrongs: Vec<Wrong>,
    /// What this relay last signed, as its file has it. None while it cannot know: the file is not there or cannot be
    /// read, and it may have signed in any decision it could have seen.
    signed: Option<Signings>,
    /// When it began not to know, and a time, in seconds since 1970, that a block is later than only if it was made
    /// after that.
    lost: Instant,
    since: u64,
    /// The highest block with its work that any peer showed since, taken or too far ahead of this node's clock.
    shown: u64,
    /// Whether the chain has caught up since the start: until then the bar is not whole.
    synced: bool,
    /// The last block this relay gave a first or a second vote.
    voted: Option<Id>,
    file: PathBuf,
    /// Block 0 of the chain: a file from another chain says nothing of this one.
    zero: Id,
    out: Vec<Out>,
}

impl Voting {
    /// The votes of the node whose directory is `dir`, whose chain starts with the block `zero` and has none later than
    /// `latest`, in seconds since 1970. A relay with no file there that can be read may have signed in any decision named
    /// by a block it could have seen: it signs nothing until a decision is named by a block made after this start.
    #[must_use]
    pub fn open(dir: &Path, zero: Id, latest: u64) -> Voting {
        let file = dir.join("votes");
        let two = |two: &[Vec<u8>]| Some([Final::decode(two.first()?)?, Final::decode(two.get(1)?)?]);
        let splits: Vec<_> = parts(&dir.join(SPLITS), &zero).chunks(2).filter_map(two).collect();
        let wrongs =
            parts(&dir.join(WRONGS), &zero).iter().filter_map(|bytes| Wrong::decode(bytes)).collect::<Vec<_>>();
        let known = |(relay, votes): &([u8; 32], Votes)| {
            wrongs.iter().any(|wrong| wrong.name() == *relay && after(wrong) >= votes.after.0)
        };
        let proofs = finals(&dir.join(FINALS), &zero);
        Voting {
            owed: splits.iter().flat_map(both).filter(|owed| !known(owed)).collect(),
            splits,
            out: wrongs.iter().cloned().map(Out::Wrong).collect(),
            wrongs,
            me: None,
            after: (0, [0; 64]),
            list: Vec::new(),
            decision: None,
            voter: false,
            taken: Vec::new(),
            waiting: Vec::new(),
            fresh: false,
            proposing: false,
            waits: Vec::new(),
            wrong: Vec::new(),
            done: None,
            ahead: Vec::new(),
            proofs,
            signed: std::fs::read(&file).ok().and_then(|bytes| read(&bytes, &zero)),
            lost: Instant::now(),
            since: latest.saturating_add(LATER),
            shown: 0,
            synced: false,
            voted: None,
            file,
            zero,
        }
    }

    /// As if its file could not be read.
    #[cfg(test)]
    pub fn forgets(&mut self) {
        self.signed = None;
    }

    /// The time a block is later than only if it is new here.
    #[cfg(test)]
    pub fn bar(&self) -> u64 {
        self.since
    }

    /// Makes the node the relay with the name `me`. Returns whether it knows what it signed.
    pub fn relays(&mut self, me: [u8; 32]) -> bool {
        self.me = Some(me);
        self.signed.is_some()
    }

    /// Names the decision: the last final block and its header's time, and the relays that vote on the next. `now` is
    /// the node's clock. Called at the start, and again once the block of an [`Out::Final`] is marked. Returns the
    /// votes kept for this decision, to be heard again.
    pub fn decide(&mut self, after: (u64, Id), time: u64, now: u64, list: Voters) -> Vec<Vote> {
        if let Some(proof) = self.done.take() {
            self.holds(proof);
        }
        // By the clock as it is now, should it have been set since. No node took a block later than that before, so this
        // relay signed nothing after it.
        self.older(now.saturating_sub(self.lost.elapsed().as_secs()));
        if self.synced && time > self.since {
            self.signed.get_or_insert(NEVER);
        }
        (self.after, self.list, self.decision) = (after, list, None);
        (self.taken, self.waiting, self.waits, self.wrong) = Default::default();
        (self.fresh, self.proposing) = (false, false);
        // A relay signs in a decision later than the last it signed in, and goes on in that one with what its file
        // has, its own votes sent again as they were.
        let listed = self.me.is_some_and(|me| self.place(&me).is_some());
        let signed = self.signed.as_ref().filter(|(last, _)| listed && (after.0 > last.0 || after == *last));
        self.voter = signed.is_some();
        if let Some((_, votes)) = signed.filter(|(last, _)| *last == after) {
            (self.taken, self.fresh) = (votes.clone(), true);
            let own = votes.iter().filter(|vote| Some(vote.relay) == self.me);
            self.out.extend(own.cloned().map(Out::Say));
        }
        let (now, later) = std::mem::take(&mut self.ahead).into_iter().partition(|vote: &Vote| vote.after == after);
        self.ahead = later;
        self.ahead.retain(|vote| vote.after.0 > after.0);
        now
    }

    /// Keeps the proof of a final block, in a file of its own too, and drops the oldest beyond what is kept: a node that
    /// was cut off and stopped still has its side of what follows.
    fn holds(&mut self, proof: Final) {
        let dir = self.file.with_file_name(FINALS);
        let file = |of: &Final| dir.join(of.after.0.to_string());
        let written = std::fs::create_dir_all(&dir)
            .and_then(|()| whole(&file(&proof), &self.zero, std::iter::once(proof.encode())));
        if let Err(e) = written {
            eprintln!("a final block's proof cannot be written down: {e}");
        }
        self.proofs.push_back(proof);
        while self.proofs.len() > PROOFS
            || self.proofs.len() > 1 && self.proofs.iter().map(weight).sum::<usize>() > PROVEN
        {
            let old = self.proofs.pop_front().map(|old| file(&old));
            old.map(std::fs::remove_file);
        }
    }

    /// Whether this is a relay that cannot know what it signed.
    #[must_use]
    pub fn unsure(&self) -> bool {
        self.me.is_some() && self.signed.is_none()
    }

    /// A peer showed a header at this height, with its work.
    pub fn shows(&mut self, height: u64) {
        self.shown = self.shown.max(height);
    }

    /// The chain's last block is the one at `height` since `now`, and `alone` if it is one block more than before. One
    /// that came with others on it, or below a header some peer showed, was made some time ago, and maybe before this
    /// relay stopped: a relay that cannot know what it signed takes none such for new. This holds with a clock that is
    /// behind, too, by up to a half-life of the difficulty: a header it refuses as too far ahead is shown all the same.
    pub fn moved(&mut self, height: u64, alone: bool, now: u64) {
        if !alone || height < self.shown {
            self.older(now);
        }
    }

    /// The chain has caught up for the first time since the start, and none of its last blocks is later than `latest`.
    /// The block that names a decision still running is among them, whatever this node's clock said before it stopped.
    pub fn caught_up(&mut self, latest: u64) {
        if !std::mem::replace(&mut self.synced, true) {
            self.since = self.since.max(latest.saturating_add(LATER));
        }
    }

    /// Whether [`Voting::caught_up`] is still to be told.
    #[must_use]
    pub fn catching_up(&self) -> bool {
        !self.synced
    }

    /// No block known by the clock's time `now` is taken for new.
    fn older(&mut self, now: u64) {
        self.since = self.since.max(now.saturating_add(LATER));
    }

    /// The relays of the decision that runs: their keys are needed until it is over, bonded or not.
    pub fn relays_of(&self) -> impl Iterator<Item = [u8; 32]> {
        self.list.iter().map(|(name, _)| *name)
    }

    /// The last final block, which names the decision that runs.
    #[must_use]
    pub fn after(&self) -> (u64, Id) {
        self.after
    }

    /// The last block this relay gave a first or a second vote.
    #[must_use]
    pub fn voted(&self) -> Option<Id> {
        self.voted
    }

    /// The proof of the newest final block known here.
    #[must_use]
    pub fn newest(&self) -> Option<&Final> {
        self.done.as_ref().or(self.proofs.back())
    }

    /// The proof of the block that became final next after the block `after`, if it is kept.
    #[must_use]
    pub fn proof(&self, after: &Id) -> Option<&Final> {
        self.proofs.iter().chain(&self.done).find(|proof| proof.after.1 == *after)
    }

    /// The proof that `block` is final, if it is kept.
    #[must_use]
    pub fn proof_of(&self, block: &Id) -> Option<&Final> {
        self.proofs.iter().chain(&self.done).find(|proof| proof.block == *block)
    }

    /// What a peer that arrives is sent of the decision that runs: the votes this node's part rests on, every two of a
    /// relay that prove it signed twice, and this relay's own.
    #[must_use]
    pub fn rests(&self) -> Vec<Vote> {
        let part = self.decision.as_ref();
        let rests = part.into_iter().flat_map(|part| part.rests().into_iter().chain(part.twice()));
        let rests: BTreeSet<(usize, Message)> = rests.collect();
        let handed =
            |vote: &&Vote| Some(vote.relay) == self.me || self.said(vote).is_some_and(|said| rests.contains(&said));
        self.taken.iter().filter(handed).cloned().collect()
    }

    /// What the votes came to since this was last asked.
    pub fn out(&mut self) -> Vec<Out> {
        std::mem::take(&mut self.out)
    }

    /// A vote that came, at the time `now`.
    pub fn hears(&mut self, vote: &Vote, chain: &impl Chain, now: Instant) -> Heard {
        let Some(from) = self.place(&vote.relay) else { return Heard::Dropped };
        let like = |other: &Message| std::mem::discriminant(&other.said) == std::mem::discriminant(&vote.message.said);
        let theirs = |held: &[Vote]| held.iter().filter(|other| other.relay == vote.relay).count();
        let ahead = vote.after.0 > self.after.0;
        let alike =
            self.taken.iter().filter(|other| other.relay == vote.relay && other.message.round == vote.message.round);
        let full = if ahead {
            theirs(&self.ahead) >= AHEAD || self.ahead.contains(vote)
        } else {
            vote.after != self.after
                || self.done.is_some()
                || self.taken.iter().any(|other| other.relay == vote.relay && other.message == vote.message)
                || alike.filter(|other| like(&other.message)).count() >= 2
        };
        let Some(key) = chain.key(&vote.relay).filter(|_| !full) else { return Heard::Dropped };
        // The signature last: it is the work.
        if !keys::vote_verify(&key, &vote.signed(), &vote.signature) {
            return Heard::Forged;
        }
        if ahead {
            self.ahead.push(vote.clone());
            return Heard::Kept;
        }
        self.blames(vote, chain);
        self.keeps(vote.clone());
        if self.decision.is_none() {
            self.begins(chain, now);
        }
        match vote.message.said {
            Said::Proposal(block, None) if !chain.known(&block) => self.waiting.push((from, vote.message)),
            _ => {
                let acts = self.decision.as_mut().map(|decision| decision.heard(from, vote.message, chain));
                self.acts(acts.unwrap_or_default(), chain, now);
            }
        }
        Heard::New
    }

    /// A final block's proof that came.
    pub fn proved(&mut self, proof: &Final, chain: &impl Chain) -> Proved {
        if proof.after != self.after || self.done.is_some() {
            return if proof.after.0 > self.after.0 { Proved::Ahead } else { Proved::Dropped };
        }
        let held = holds(proof, &self.list, chain);
        if held == Proved::Final {
            self.takes(proof);
        }
        held
    }

    /// A proof that another block than `own` has it is final after the same one, by the relays `list` of that decision.
    /// It is kept beside this node's, on the disk too, for the two together show who signed both; one for a decision,
    /// the first that holds. The node keeps to its own block.
    pub fn splits(&mut self, own: &Final, other: &Final, list: &Voters, chain: &impl Chain) -> Proved {
        // Older ones prove nothing in a block any more.
        self.splits.retain(|[old, _]| old.after.0.saturating_add(money::HOLD) > self.after.0);
        let full = self.splits.iter().flatten().map(weight).sum::<usize>() >= PAIRS;
        if full
            || self.splits.iter().any(|[own, _]| own.after == other.after)
            || own.after != other.after
            || own.block == other.block
        {
            return Proved::Dropped;
        }
        let held = holds(other, list, chain);
        if held == Proved::Final {
            let two = [own.clone(), other.clone()];
            self.owed.extend(both(&two));
            self.splits.push(two);
            let proofs = self.splits.iter().flatten().map(Final::encode);
            if let Err(e) = whole(&self.file.with_file_name(SPLITS), &self.zero, proofs) {
                eprintln!("two blocks final after one, and their proofs cannot be written down: {e}");
            }
        }
        held
    }

    /// The last two proofs that different blocks are final after the same one, for a peer that arrives.
    #[must_use]
    pub fn split(&self) -> Option<&[Final; 2]> {
        self.splits.last()
    }

    /// A proof of a decision after the one that runs here, named by a block of this node's chain above its last
    /// final one: `list` is who votes after that block. It is taken if it holds, and if those who signed it have more
    /// than two thirds of the coins in the decision that runs here too. One of them at least is honest, and none such
    /// votes in a decision before it has seen the block that names it final: so that block is, and the decisions
    /// between are over. The relays of a chain made for this node are on no list it has.
    pub fn skips(&mut self, proof: &Final, time: u64, now: u64, list: Voters, chain: &impl Chain) -> Proved {
        let later = proof.after.0 > self.after.0 && proof.enough(&self.list);
        let held = if later { holds(proof, &list, chain) } else { Proved::Dropped };
        if held == Proved::Final {
            // Votes kept for it are of a decision that is over.
            drop(self.decide(proof.after, time, now, list));
            self.takes(proof);
        }
        held
    }

    /// Takes a proof that holds. With this relay's own vote in it and a file that says it last signed in a decision
    /// before, the file is from an old copy: it is put aside, and the relay is as one that has none.
    fn takes(&mut self, proof: &Final) {
        let own = proof.votes.iter().any(|(relay, _)| Some(*relay) == self.me);
        if own && self.signed.as_ref().is_some_and(|(last, _)| last.0 < proof.after.0) {
            let _ = std::fs::rename(&self.file, self.file.with_extension("old"));
            (self.signed, self.lost, self.voter) = (None, Instant::now(), false);
        }
        self.done = Some(proof.clone());
        self.out.push(Out::Final(proof.clone()));
    }

    /// What the time `now` brings: the decision's beginning once a block may be proposed, the proposals whose
    /// block has come, this relay's proposal, and the waits that are over.
    pub fn tick(&mut self, chain: &impl Chain, now: Instant) {
        for (relay, votes) in std::mem::take(&mut self.owed) {
            match chain.key(&relay) {
                Some(key) => self.shows_wrong(Wrong { key, proof: Proof::Votes(votes) }),
                None => self.owed.push((relay, votes)),
            }
        }
        if self.done.is_some() || self.list.is_empty() {
            return;
        }
        if self.decision.is_none() {
            if self.taken.is_empty() && chain.proposal().is_none() {
                return;
            }
            self.begins(chain, now);
        }
        let Some(decision) = self.decision.as_mut() else { return };
        let here = |(_, message): &(usize, Message)| match message.said {
            Said::Proposal(block, _) => chain.known(&block),
            _ => true,
        };
        let (here, waiting): (Vec<_>, Vec<_>) = std::mem::take(&mut self.waiting).into_iter().partition(here);
        self.waiting = waiting;
        let mut acts: Vec<Act> =
            here.into_iter().flat_map(|(from, message)| decision.heard(from, message, chain)).collect();
        if std::mem::take(&mut self.fresh) {
            // Together, votes that make two thirds for a block all count, which one by one they may not have: a
            // round this node was not yet in, or a relay's third of a kind.
            let place = |relay: &[u8; 32]| self.list.iter().position(|(name, _)| name == relay);
            let all: Vec<(usize, Message)> =
                self.taken.iter().filter_map(|vote| Some((place(&vote.relay)?, vote.message))).collect();
            acts.extend(decision.handed(&all, chain));
        }
        let (over, waits): (Vec<_>, Vec<_>) =
            std::mem::take(&mut self.waits).into_iter().partition(|(at, ..)| *at <= now);
        self.waits = waits;
        acts.extend(over.into_iter().flat_map(|(_, round, step)| decision.waited(round, step, chain)));
        self.acts(acts, chain, now);
        let again = self.proposes(chain);
        self.acts(again, chain, now);
    }

    fn place(&self, relay: &[u8; 32]) -> Option<usize> {
        self.list.iter().position(|(name, _)| name == relay)
    }

    /// A vote as the decision has it: its voter's place on the list, and what is said.
    fn said(&self, vote: &Vote) -> Option<(usize, Message)> {
        Some((self.place(&vote.relay)?, vote.message))
    }

    /// Begins the decision: as a voter, after what its file has, or as one who only counts, in a place past the
    /// list's end.
    fn begins(&mut self, chain: &impl Chain, now: Instant) {
        let me = self.me.filter(|_| self.voter).and_then(|me| self.place(&me));
        let coins = self.list.iter().map(|(_, coins)| *coins).collect();
        let before: Vec<(usize, Message)> = self.taken.iter().filter_map(|vote| self.said(vote)).collect();
        let (decision, acts) = Decision::new(coins, me.unwrap_or(self.list.len()), &before);
        self.decision = Some(decision);
        self.acts(acts, chain, now);
    }

    /// Does what the decision answers.
    fn acts(&mut self, acts: Vec<Act>, chain: &impl Chain, now: Instant) {
        let mut acts = VecDeque::from(acts);
        while let Some(act) = acts.pop_front() {
            match act {
                Act::Say(message) => self.says(message, chain),
                Act::Propose => {
                    self.proposing = true;
                    acts.extend(self.proposes(chain));
                }
                Act::Wait(round, step) if self.voter => {
                    let first = if step == Step::First { PROPOSAL } else { VOTE };
                    self.waits.push((now + (first + MORE * round).min(LONGEST), round, step));
                }
                Act::Wait(..) => {}
                Act::Final(block) => self.finishes(block),
            }
        }
    }

    /// This relay's proposal, if it has the turn and there is a block for it.
    fn proposes(&mut self, chain: &impl Chain) -> Vec<Act> {
        if !(self.proposing && self.voter) {
            return Vec::new();
        }
        let (Some(block), Some(decision)) = (chain.proposal(), self.decision.as_mut()) else { return Vec::new() };
        self.proposing = false;
        decision.propose(block, chain)
    }

    /// Signs what the decision has this relay say, and writes it down with what it rests on before it is sent: a
    /// relay whose file cannot be written says nothing more in this decision.
    fn says(&mut self, message: Message, chain: &impl Chain) {
        let Some(me) = self.me.filter(|_| self.voter) else { return };
        // Unsigned, it is as if the vote were lost on its way.
        let Some(signature) = chain.sign(&coinbase::wrong::voted(&self.after, message)) else { return };
        let vote = Vote { relay: me, after: self.after, message, signature: Box::new(signature) };
        let signed = (self.after, [self.rests(), vec![vote.clone()]].concat());
        if write(&self.file, &self.zero, &signed).is_err() {
            self.voter = false;
            return;
        }
        self.signed = Some(signed);
        if let Said::First(Some(block), _) | Said::Second(Some(block)) = message.said {
            self.voted = Some(block);
        }
        self.keeps(vote.clone());
        self.out.push(Out::Say(vote));
    }

    /// Keeps a vote of the decision. Of another relay's `EACH` or more the earliest goes, a second vote for a block
    /// last, for the proof is made of those; but none the decision rests on, for nobody else may have it to show. Those
    /// of rounds beyond the next are counted apart: a relay may sign any number of them at once, and would else push
    /// out here what shows that it signed twice. This relay's own all stay, three a round at most: its file is to have
    /// whatever it signed here.
    fn keeps(&mut self, vote: Vote) {
        let next = self.decision.as_ref().map_or(0, Decision::round).saturating_add(1);
        let beyond = |of: &Vote| of.message.round > next;
        let theirs = |held: &Vote| held.relay == vote.relay && beyond(held) == beyond(&vote);
        while Some(vote.relay) != self.me && self.taken.iter().filter(|held| theirs(held)).count() >= EACH {
            let rests = self.decision.as_ref().map_or_default(Decision::rests);
            let spare = |held: &Vote| theirs(held) && self.said(held).is_none_or(|said| !rests.contains(&said));
            let rank = |held: &Vote| (matches!(held.message.said, Said::Second(Some(_))), held.message.round);
            let first = self.taken.iter().enumerate().filter(|(_, held)| spare(held));
            let Some((at, _)) = first.min_by_key(|(_, held)| rank(held)) else { break };
            self.taken.remove(at);
        }
        self.taken.push(vote);
        self.fresh = true;
    }

    /// Shows a relay whose new vote is against one of its kept: once a decision.
    fn blames(&mut self, vote: &Vote, chain: &impl Chain) {
        let other = self.taken.iter().find(|held| held.relay == vote.relay && held.message.against(vote.message));
        let (Some(other), false, Some(key)) = (other, self.wrong.contains(&vote.relay), chain.key(&vote.relay)) else {
            return;
        };
        let said = [(other.message, other.signature.clone()), (vote.message, vote.signature.clone())];
        self.wrong.push(vote.relay);
        self.shows_wrong(Wrong { key, proof: Proof::Votes(Votes { after: self.after, said }) });
    }

    /// Hands out what shows a relay's wrong, written down first: the last of each relay, while a block may take it.
    fn shows_wrong(&mut self, wrong: Wrong) {
        let recent = |old: &Wrong| after(old).saturating_add(money::HOLD) > self.after.0;
        self.wrongs.retain(|old| old.name() != wrong.name() && recent(old));
        self.wrongs.push(wrong.clone());
        let file = self.file.with_file_name(WRONGS);
        if let Err(e) = whole(&file, &self.zero, self.wrongs.iter().map(Wrong::encode)) {
            eprintln!("two votes that show a relay's wrong cannot be written down: {e}");
        }
        self.out.push(Out::Wrong(wrong));
    }

    /// The proof of the block the decision made final: of the second votes for it of the first round that has two
    /// thirds of them, the fewest that are enough, those with the most coins first: never more than the honest relays
    /// while they have two thirds, however many others there are. Of more than a message carries the block is final for
    /// no one, and blocks go on: a node that says so could show it to no other.
    fn finishes(&mut self, block: Id) {
        let rounds: BTreeSet<u32> = self.taken.iter().map(|vote| vote.message.round).collect();
        for round in rounds {
            let said = Message { round, said: Said::Second(Some(block)) };
            let mut votes: Vec<Signed> = (self.taken.iter().filter(|vote| vote.message == said))
                .map(|vote| (vote.relay, vote.signature.clone()))
                .collect();
            let coins: HashMap<[u8; 32], u64> = self.list.iter().copied().collect();
            let of = |(relay, _): &Signed| u128::from(coins.get(relay).copied().unwrap_or(0));
            let all: u128 = coins.values().copied().map(u128::from).sum();
            votes.sort_by_key(|vote| Reverse(of(vote)));
            let mut said = 0;
            votes.retain(|vote| {
                let more = 3 * said <= 2 * all;
                said += of(vote);
                more
            });
            if votes.len() > SIGNED {
                eprintln!("the votes for a final block are of more relays than its proof holds: none is final");
                return;
            }
            votes.sort_by_key(|(relay, _)| *relay);
            let proof = Final { after: self.after, block, round, votes };
            if proof.enough(&self.list) {
                self.done = Some(proof.clone());
                self.out.push(Out::Final(proof));
                return;
            }
        }
    }
}

/// Writes in `dir` the file of a relay that never signed a vote on the chain that starts with the block `zero`.
///
/// # Errors
/// If it cannot be written.
pub fn never(dir: &Path, zero: &Id) -> io::Result<()> {
    write(&dir.join("votes"), zero, &NEVER)
}

/// What a relay last signed: the decision, and the votes it rested on there as it signed, its own among them.
type Signings = ((u64, Id), Vec<Vote>);

/// That of one that never signed: no decision is named by such a block.
const NEVER: Signings = ((0, [0; 64]), Vec::new());

/// What a relay's file says after the first block of its chain, each vote after its length.
fn read(mut b: &[u8], zero: &Id) -> Option<Signings> {
    let b = &mut b;
    if tx::take::<64>(b)? != zero {
        return Some(NEVER);
    }
    let after = (u64::from_le_bytes(*tx::take(b)?), *tx::take(b)?);
    let mut votes = Vec::new();
    while !b.is_empty() {
        votes.push(Vote::decode(part(b)?).filter(|vote| vote.after == after)?);
    }
    Some((after, votes))
}

/// Beside the votes' file: the file of two proofs each that different blocks are final after the same one, that of the
/// relays shown by two votes, and the folder of the last final blocks' proofs, a file each.
const SPLITS: &str = "splits";
const WRONGS: &str = "wrongs";
const FINALS: &str = "finals";

/// The newest proofs in the folder `dir`, oldest first: as many as are kept, whatever else lies there. One file is read
/// at a time, and none longer than a proof that one message carries.
fn finals(dir: &Path, zero: &Id) -> VecDeque<Final> {
    let files = std::fs::read_dir(dir).into_iter().flatten().flatten();
    let short = |file: &std::fs::DirEntry| file.metadata().is_ok_and(|of| of.len() <= link::MOST as u64);
    let mut heights: Vec<u64> =
        files.filter(short).filter_map(|file| file.file_name().to_str()?.parse().ok()).collect();
    heights.sort_unstable();
    let (mut kept, mut held) = (VecDeque::new(), 0);
    for height in heights.iter().rev() {
        let bytes = parts(&dir.join(height.to_string()), zero);
        let Some(proof) = bytes.first().and_then(|bytes| Final::decode(bytes)) else { continue };
        held += weight(&proof);
        if kept.len() == PROOFS || held > PROVEN && !kept.is_empty() {
            break;
        }
        kept.push_front(proof);
    }
    kept
}

/// About the bytes of a proof.
fn weight(proof: &Final) -> usize {
    proof.votes.len() * size_of::<[u8; 32 + T_SIGNATURE]>()
}

/// The height of the block that names the decision of a wrong shown by two votes.
fn after(wrong: &Wrong) -> u64 {
    match &wrong.proof {
        Proof::Votes(votes) => votes.after.0,
        Proof::Notices(_) => 0,
    }
}

/// The parts of a file [`whole`] wrote for the chain that starts with the block `zero`: none of another chain's, or of
/// one that cannot be read.
fn parts(file: &Path, zero: &Id) -> Vec<Vec<u8>> {
    let bytes = std::fs::read(file).unwrap_or_default();
    let mut b = &bytes[..];
    let ours = tx::take::<64>(&mut b) == Some(zero);
    std::iter::from_fn(|| part(&mut b).filter(|_| ours)).map(<[u8]>::to_vec).collect()
}

/// The next of a file's parts, each after its length.
fn part<'a>(b: &mut &'a [u8]) -> Option<&'a [u8]> {
    let len = usize::try_from(u32::from_le_bytes(*tx::take(b)?)).ok()?;
    let (part, rest) = b.split_at_checked(len)?;
    *b = rest;
    Some(part)
}

/// Each relay that signed both of two proofs with what shows it: two second votes of one round. Of different rounds
/// they show nothing by themselves.
fn both([one, other]: &[Final; 2]) -> Vec<([u8; 32], Votes)> {
    let said = |of: &Final| Message { round: of.round, said: Said::Second(Some(of.block)) };
    let (first, second) = (said(one), said(other));
    let shows = |(relay, signature): &Signed| {
        let (_, again) = other.votes.iter().find(|(signer, _)| signer == relay)?;
        let said = [(first, signature.clone()), (second, again.clone())];
        Some((*relay, Votes { after: one.after, said }))
    };
    one.votes.iter().filter(|_| first.against(second)).filter_map(shows).collect()
}

/// Writes the votes' file: a vote leaves only after.
fn write(file: &Path, zero: &Id, (after, votes): &Signings) -> io::Result<()> {
    let named = [&zero[..], &after.0.to_le_bytes(), &after.1].concat();
    whole(file, &named, votes.iter().map(Vote::encode))
}

/// Writes a file whole beside the old one, on the disk before it takes its name: `head`, then each part after its
/// length.
fn whole(file: &Path, head: &[u8], parts: impl Iterator<Item = Vec<u8>>) -> io::Result<()> {
    let mut bytes = head.to_vec();
    for part in parts {
        bytes.extend(u32::try_from(part.len()).map_err(io::Error::other)?.to_le_bytes());
        bytes.extend(part);
    }
    let new = file.with_extension("new");
    let mut made = File::create(&new)?;
    made.write_all(&bytes)?;
    made.sync_all()?;
    drop(made);
    std::fs::rename(new, file)?;
    // Here the new name is on the disk only once its folder is: a power cut could bring the old file back.
    #[cfg(unix)]
    if let Some(dir) = file.parent() {
        File::open(dir)?.sync_all()?;
    }
    Ok(())
}

/// Whether a block's proof holds for the decision whose relays are `list`: its relays are on the list, each once, with
/// more than two thirds of the coins, and each signature is its relay's. The signatures last, for they are the work, and
/// none after the first that is not.
fn holds(proof: &Final, list: &[([u8; 32], u64)], chain: &impl Chain) -> Proved {
    let names: BTreeSet<&[u8; 32]> = list.iter().map(|(name, _)| name).collect();
    if proof.votes.len() > names.len() || !proof.votes.iter().all(|(relay, _)| names.contains(relay)) {
        return Proved::Dropped;
    }
    let keys = || proof.votes.iter().map(|(relay, _)| chain.key(relay)).collect::<Option<Vec<_>>>();
    let Some(keys) = Some(proof).filter(|proof| proof.enough(list)).and_then(|_| keys()) else {
        return Proved::Dropped;
    };
    let signed = proof.signed();
    let own = |(key, (_, signature)): (&[u8; T_KEY], &Signed)| keys::vote_verify(key, &signed, signature);
    if keys.iter().map(|key| &**key).zip(&proof.votes).all(own) { Proved::Final } else { Proved::Forged }
}

#[cfg(test)]
mod tests {
    use super::*;

    const AFTER: (u64, Id) = (7, [9; 64]);
    const BLOCK: Id = [5; 64];
    const ZERO: Id = [0; 64];

    /// Four relays' keys, in the order of their names.
    fn relays() -> Vec<keys::Identity> {
        let mut relays: Vec<keys::Identity> = (1..=4).map(|seed| keys::Identity::new([seed; 32])).collect();
        relays.sort_by_key(|relay| keys::node_name(relay.key()));
        relays
    }

    fn listed(relays: &[keys::Identity]) -> Vec<([u8; 32], u64)> {
        relays.iter().map(|relay| (keys::node_name(relay.key()), 10)).collect()
    }

    /// What a node has of the chain: the blocks here, the one it would propose, and which relay it is.
    struct Here<'a> {
        relays: &'a [keys::Identity],
        me: Option<usize>,
        blocks: Vec<Id>,
        proposal: Option<Id>,
    }

    impl Judge for Here<'_> {
        fn fresh(&self, block: &Id) -> bool {
            self.blocks.contains(block)
        }
    }

    impl Chain for Here<'_> {
        fn known(&self, block: &Id) -> bool {
            self.blocks.contains(block)
        }

        fn proposal(&self) -> Option<Id> {
            self.proposal
        }

        fn sign(&self, vote: &Digest) -> Option<[u8; T_SIGNATURE]> {
            Some(self.relays[self.me?].vote(vote, [7; 32]))
        }

        fn key(&self, relay: &[u8; 32]) -> Option<Box<[u8; T_KEY]>> {
            let named = self.relays.iter().find(|identity| keys::node_name(identity.key()) == *relay);
            named.map(|identity| Box::new(*identity.key()))
        }
    }

    fn place(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!("coin-votes-{}-{name}", std::process::id()))
    }

    fn dir(name: &str) -> PathBuf {
        let dir = place(name);
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// The votes of the node in `dir`, which with `new` has signed none, as the relay `me` if it is one.
    fn opened(dir: &Path, me: Option<[u8; 32]>, new: bool, latest: u64) -> Voting {
        if new {
            never(dir, &ZERO).unwrap();
        }
        let mut node = Voting::open(dir, ZERO, latest);
        assert!(me.is_none_or(|me| node.relays(me)));
        node
    }

    /// Each relay's part and that of a node with no bond, all at one decision, and what each has of the chain.
    fn nodes<'a>(name: &str, relays: &'a [keys::Identity]) -> (Vec<Voting>, Vec<Here<'a>>) {
        let names = listed(relays).into_iter().map(|(name, _)| Some(name)).chain([None]);
        let node = |(at, me)| {
            let mut node = opened(&dir(&format!("{name}-{at}")), me, true, 0);
            assert_eq!(node.decide(AFTER, 1, 1, listed(relays)), []);
            let here = Here { relays, me: me.map(|_| at), blocks: vec![BLOCK], proposal: Some(BLOCK) };
            (node, here)
        };
        names.enumerate().map(node).unzip()
    }

    /// Lets the time `now` come and every vote said reach every other node, until none says more. Those in
    /// `silent` are heard by no one. Returns what each came to beside its own votes.
    fn run(nodes: &mut [Voting], heres: &[Here<'_>], now: Instant, silent: &[usize]) -> Vec<Vec<Out>> {
        let mut came = vec![Vec::new(); nodes.len()];
        loop {
            let mut said = Vec::new();
            for (at, node) in nodes.iter_mut().enumerate() {
                node.tick(&heres[at], now);
                for out in node.out() {
                    match out {
                        Out::Say(vote) if !silent.contains(&at) => said.push((at, vote)),
                        Out::Say(_) => {}
                        other => came[at].push(other),
                    }
                }
            }
            if said.is_empty() {
                return came;
            }
            for (from, vote) in said {
                for (at, node) in nodes.iter_mut().enumerate().filter(|(at, _)| *at != from) {
                    node.hears(&vote, &heres[at], now);
                }
            }
        }
    }

    #[test]
    fn four_relays_make_a_block_final_and_its_proof_does_so_for_a_node_that_heard_no_vote() {
        let relays = relays();
        let (list, (mut nodes, heres)) = (listed(&relays), nodes("final", &relays));
        let came = run(&mut nodes, &heres, Instant::now(), &[]);
        for came in &came {
            let [Out::Final(proof)] = &came[..] else { panic!("one final block: {came:?}") };
            assert_eq!((proof.after, proof.block, proof.round), (AFTER, BLOCK, 0));
            assert!(proof.enough(&list));
        }
        assert!(nodes.iter().take(4).all(|node| node.voted() == Some(BLOCK)) && nodes[4].voted().is_none());
        let Out::Final(proof) = &came[4][0] else { unreachable!() };
        let late = |name: &str, list: &[([u8; 32], u64)]| {
            let mut late = opened(&dir(name), None, false, 0);
            late.decide(AFTER, 1, 1, list.to_vec());
            late
        };
        // Invariant: a proof holds only whole: two thirds of this list's coins, each relay on the list, each
        // signature its own over this block, round and decision.
        let mut node = late("final-late", &list);
        let mut refuses = |came, spoil: fn(&mut Final)| {
            let mut other = proof.clone();
            spoil(&mut other);
            assert_eq!(node.proved(&other, &heres[4]), came);
        };
        refuses(Proved::Dropped, |proof| proof.votes.truncate(2));
        refuses(Proved::Forged, |proof| proof.votes[0].1[9] ^= 1);
        refuses(Proved::Forged, |proof| proof.round = 1);
        refuses(Proved::Forged, |proof| proof.block[0] ^= 1);
        refuses(Proved::Dropped, |proof| proof.votes[1].0 = [0xEE; 32]);
        let mut others = list.clone();
        (others[0].0, others[1].0) = ([0xEE; 32], [0xEF; 32]);
        assert_eq!(late("final-other", &others).proved(proof, &heres[4]), Proved::Dropped, "another list");
        // A node that was away takes the newest proof alone, if it holds for the relays that vote after the block that
        // names it and for those this node knows.
        let mut away = late("final-away", &list);
        let mut skips = |known: &Voters, list: &Voters| {
            away.decide((3, [1; 64]), 1, 1, known.clone());
            assert_eq!(away.proved(proof, &heres[4]), Proved::Ahead);
            (away.skips(proof, 1, 1, list.clone(), &heres[4]), away.after().0, away.out())
        };
        assert_eq!(skips(&list, &others), (Proved::Dropped, 3, vec![]), "another list");
        assert_eq!(skips(&others, &list), (Proved::Dropped, 3, vec![]), "relays strange to this node");
        assert_eq!(skips(&vec![], &list), (Proved::Dropped, 3, vec![]));
        assert_eq!(skips(&list, &list), (Proved::Final, AFTER.0, vec![Out::Final(proof.clone())]));
        assert_eq!(away.skips(proof, 1, 1, list.clone(), &heres[4]), Proved::Dropped, "not ahead any more");
        let mut ahead = proof.clone();
        ahead.after.0 += 1;
        assert_eq!(node.proved(&ahead, &heres[4]), Proved::Ahead);
        ahead.after.0 -= 2;
        assert_eq!(node.proved(&ahead, &heres[4]), Proved::Dropped, "of a decision gone by");
        assert_eq!(node.proved(proof, &heres[4]), Proved::Final);
        assert_eq!(node.out(), vec![Out::Final(proof.clone())]);
        assert_eq!(node.proved(proof, &heres[4]), Proved::Dropped, "the decision is over");
        // It is kept for who asks for the block final after that one.
        assert_eq!(node.decide((8, BLOCK), 2, 2, list), []);
        assert_eq!((node.proof(&AFTER.1), node.newest(), node.proof(&BLOCK)), (Some(proof), Some(proof), None));
    }

    #[test]
    fn with_one_relay_unheard_the_others_make_the_block_final_a_round_on() {
        let relays = relays();
        let (mut nodes, heres) = nodes("unheard", &relays);
        let start = Instant::now();
        let came = run(&mut nodes, &heres, start, &[0]);
        assert!(came[1..].iter().all(Vec::is_empty), "the first round's proposer is not heard: {came:?}");
        let mut all = vec![Vec::new(); nodes.len()];
        for waited in 1..=6 {
            let came = run(&mut nodes, &heres, start + LONGEST * waited, &[0]);
            all.iter_mut().zip(came).for_each(|(all, came)| all.extend(came));
        }
        for came in &all[1..] {
            let [Out::Final(proof)] = &came[..] else { panic!("one final block: {came:?}") };
            assert_eq!((proof.block, proof.round, proof.votes.len()), (BLOCK, 1, 3));
        }
    }

    #[test]
    fn a_vote_is_taken_once_from_a_relay_of_the_decision_and_two_against_each_other_show_it() {
        let relays = relays();
        let (list, (mut nodes, heres)) = (listed(&relays), nodes("taken", &relays));
        let (node, here, now) = (&mut nodes[4], &heres[4], Instant::now());
        let signed = |relay: usize, after: (u64, Id), message: Message| {
            let signature = Box::new(relays[relay].vote(&coinbase::wrong::voted(&after, message), [7; 32]));
            Vote { relay: list[relay].0, after, message, signature }
        };
        let second = |block: u8| signed(2, AFTER, Message { round: 0, said: Said::Second(Some([block; 64])) });
        assert_eq!(node.hears(&second(1), here, now), Heard::New);
        assert_eq!(node.hears(&second(1), here, now), Heard::Dropped, "held already");
        assert_eq!(node.out(), []);
        assert_eq!(node.hears(&second(2), here, now), Heard::New);
        let out = node.out();
        let [Out::Wrong(wrong)] = &out[..] else { panic!("two votes against each other: {out:?}") };
        assert!(wrong.proved() && wrong.name() == list[2].0);
        assert_eq!(node.hears(&second(3), here, now), Heard::Dropped, "a third of a kind in a round");
        // Invariant: nothing is taken that this decision's relays did not sign for this decision.
        let first = Message { round: 0, said: Said::First(None, None) };
        let mut forged = signed(1, AFTER, first);
        forged.message.round = 1;
        assert_eq!(node.hears(&forged, here, now), Heard::Forged, "signed for another round");
        forged = signed(1, AFTER, first);
        forged.relay = list[3].0;
        assert_eq!(node.hears(&forged, here, now), Heard::Forged, "another relay's signature");
        forged.relay = [0xEE; 32];
        assert_eq!(node.hears(&forged, here, now), Heard::Dropped, "no relay of the decision");
        assert_eq!(node.hears(&signed(1, (6, [9; 64]), first), here, now), Heard::Dropped, "a decision gone by");
        assert_eq!(node.hears(&signed(1, (7, [8; 64]), first), here, now), Heard::Dropped, "another block's");
        // One of a decision to come is kept until this node is there, of a relay so many.
        let later = (8, BLOCK);
        let ahead: Vec<Vote> = (0..=u32::try_from(AHEAD).unwrap())
            .map(|round| signed(1, later, Message { round, said: first.said }))
            .collect();
        for vote in &ahead[..AHEAD] {
            assert_eq!(node.hears(vote, here, now), Heard::Kept);
        }
        assert_eq!(node.hears(&ahead[0], here, now), Heard::Dropped, "kept already");
        assert_eq!(node.hears(&ahead[AHEAD], here, now), Heard::Dropped, "more than is kept of a relay");
        assert_eq!(node.out(), []);
        assert_eq!(node.decide(later, 2, 2, list), ahead[..AHEAD]);
    }

    /// Runs one decision in which each relay of `who` is stopped as its vote number `stop` is due to be sent, `sent` or
    /// not, and is started again at once: what it was to send with it is lost. Returns the votes of each such relay, and
    /// the round of the proof every node then has.
    fn stopped(name: &str, relays: &[keys::Identity], who: &[usize], stop: usize, sent: bool) -> (Vec<Vec<Vote>>, u32) {
        let ((mut nodes, heres), start) = (nodes(name, relays), Instant::now());
        let (mut votes, mut stops) = (vec![Vec::new(); nodes.len()], who.to_vec());
        for waited in 0..=12 {
            let now = start + LONGEST * waited;
            loop {
                let mut said = Vec::new();
                for at in 0..nodes.len() {
                    nodes[at].tick(&heres[at], now);
                    let mut stopped = false;
                    for out in nodes[at].out() {
                        let Out::Say(vote) = out else { continue };
                        votes[at].push(vote.clone());
                        let last = votes[at].len() == stop && stops.contains(&at);
                        said.extend((!stopped && (!last || sent)).then_some((at, vote)));
                        stopped |= last;
                    }
                    if stopped {
                        stops.retain(|stopping| *stopping != at);
                        let me = Some(listed(relays)[at].0);
                        nodes[at] = opened(&place(&format!("{name}-{at}")), me, false, 0);
                        nodes[at].decide(AFTER, 1, 1, listed(relays));
                        let others = nodes.iter().enumerate().filter(|(other, _)| *other != at);
                        let rests: Vec<Vote> = others.flat_map(|(_, node)| node.rests()).collect();
                        for vote in &rests {
                            _ = nodes[at].hears(vote, &heres[at], now);
                        }
                    }
                }
                if said.is_empty() {
                    break;
                }
                for (from, vote) in said {
                    for (at, node) in nodes.iter_mut().enumerate().filter(|(at, _)| *at != from) {
                        node.hears(&vote, &heres[at], now);
                    }
                }
            }
        }
        let proofs: Vec<&Final> = nodes.iter().filter_map(Voting::newest).collect();
        assert!(proofs.len() == nodes.len() && proofs.iter().all(|proof| proof.block == BLOCK), "{name}: {stops:?}");
        (who.iter().map(|at| votes[*at].clone()).collect(), proofs[0].round)
    }

    #[test]
    fn relays_that_stop_at_any_vote_go_on_in_the_same_decision_and_sign_no_two_against_each_other() {
        let relays = relays();
        // One of them, two, which are more than a third, and all: each at each of its first votes, that one sent or lost.
        for (at, who) in [&[0][..], &[2], &[0, 1], &[2, 3], &[0, 1, 2, 3]].into_iter().enumerate() {
            for (stop, sent) in (1..=3).flat_map(|stop| [(stop, false), (stop, true)]) {
                let (votes, round) = stopped(&format!("stopped-{at}-{stop}-{sent}"), &relays, who, stop, sent);
                assert!(round <= 4, "{who:?} stopped at {stop}: round {round}");
                for votes in votes {
                    let against = |one: &Vote| votes.iter().any(|other| one.message.against(other.message));
                    assert!(votes.len() > 1 && !votes.iter().any(against), "{who:?} stopped at {stop}: {votes:?}");
                }
            }
        }
    }

    #[test]
    fn what_a_decision_rests_on_is_kept_through_any_number_of_rounds() {
        let relays = relays();
        let (list, (mut nodes, heres)) = (listed(&relays), nodes("long", &relays));
        let (node, here, now) = (&mut nodes[0], &heres[0], Instant::now());
        // It has the first turn, and two more votes for its block bind it.
        node.tick(here, now);
        let mut says = |relay: usize, round: u32, said: Said| {
            let message = Message { round, said };
            let signature = Box::new(relays[relay].vote(&coinbase::wrong::voted(&AFTER, message), [7; 32]));
            assert_eq!(
                node.hears(&Vote { relay: list[relay].0, after: AFTER, message, signature }, here, now),
                Heard::New
            );
        };
        let first = Said::First(Some(BLOCK), None);
        for relay in [1, 2] {
            says(relay, 0, first);
        }
        // The two go on for more rounds than votes are kept of one.
        for round in 1..=u32::try_from(EACH).unwrap() {
            for said in [Said::First(None, None), Said::Second(None)] {
                for relay in [1, 2] {
                    says(relay, round, said);
                }
            }
        }
        let held = |votes: &[Vote]| votes.iter().filter(|vote| vote.message.said == first).count();
        assert_eq!((held(&node.rests()), node.taken.len() <= 2 * (EACH + 1) + EACH), (3, true));
        // So one that comes back is told what binds the others.
        let mut back = opened(&place("long-1"), Some(list[1].0), false, 0);
        back.decide(AFTER, 1, 1, list.clone());
        node.rests().iter().for_each(|vote| _ = back.hears(vote, &heres[1], now));
        assert_eq!(held(&back.taken), 3);
        // Of its own votes none goes, however many: its file has them all.
        let own = |votes: &[Vote], relay: usize| votes.iter().filter(|vote| vote.relay == list[relay].0).count();
        let before = own(&node.taken, 0);
        for round in 100..=100 + u32::try_from(EACH).unwrap() {
            let message = Message { round, said: Said::Second(None) };
            for (relay, _) in &list[..2] {
                node.keeps(Vote { relay: *relay, after: AFTER, message, signature: Box::new([0; T_SIGNATURE]) });
            }
        }
        assert_eq!(own(&node.rests(), 0), before + EACH + 1);
        // Another's go: as many stay of the rounds up to the next as of those beyond, beside the one that binds.
        assert!(own(&node.taken, 1) <= 2 * EACH + 1);
    }

    #[test]
    fn votes_of_rounds_far_on_push_out_none_that_shows_their_relay_signed_twice() {
        let relays = relays();
        let (list, (mut nodes, heres)) = (listed(&relays), nodes("beyond", &relays));
        let (node, here) = (&mut nodes[4], &heres[4]);
        let mut says = |round: u32, block: Id| {
            let message = Message { round, said: Said::Second(Some(block)) };
            let signature = Box::new(relays[1].vote(&coinbase::wrong::voted(&AFTER, message), [7; 32]));
            node.hears(&Vote { relay: list[1].0, after: AFTER, message, signature }, here, Instant::now());
            (node.taken.len(), node.out())
        };
        says(0, BLOCK);
        for round in 100..=100 + 2 * u32::try_from(EACH).unwrap() {
            assert!(says(round, BLOCK).0 <= EACH + 1, "as many as are kept of one, beside the first");
        }
        let [Out::Wrong(wrong)] = &says(0, [6; 64]).1[..] else { panic!("the first is still here") };
        assert!(wrong.proved() && wrong.name() == list[1].0);
    }

    #[test]
    fn a_proof_carries_the_fewest_votes_that_are_enough_and_of_more_than_it_holds_none_is_made() {
        // Each relay with its coins has given its second vote; the names tell nothing of who has more.
        let voted = |coins: &[u64], silent: usize| {
            let name = |at: usize| std::array::from_fn(|byte| (coins.len() - at).to_be_bytes()[byte % 8]);
            let list: Voters = coins.iter().enumerate().map(|(at, coins)| (name(at), *coins)).collect();
            let mut node = opened(&dir("fewest"), None, false, 0);
            node.decide(AFTER, 1, 1, list.clone());
            let message = Message { round: 0, said: Said::Second(Some(BLOCK)) };
            let vote = |(relay, _): &([u8; 32], u64)| {
                let signature = Box::new([0; T_SIGNATURE]);
                Vote { relay: *relay, after: AFTER, message, signature }
            };
            node.taken = list[silent..].iter().map(vote).collect();
            node.finishes(BLOCK);
            let proof = node.done.clone();
            assert!(proof.as_ref().is_none_or(|proof| proof.enough(&list) && Final::decode(&proof.encode()).is_some()));
            proof.map(|proof| proof.votes.len())
        };
        let made = |coins: &[u64]| voted(coins, 0);
        // As many as the bond's controller aims for, and one with just under a third of the coins that says nothing.
        let honest = usize::try_from(money::TARGET).unwrap();
        assert_eq!(voted(&[&[5 * money::TARGET - 1][..], &vec![10; honest]].concat(), 1), Some(honest));
        assert_eq!((made(&[10; 65]), made(&[10; 200]), made(&[10; 1_000])), (Some(44), Some(134), Some(667)));
        assert_eq!(made(&[&[1; 100][..], &[50; 6]].concat()), Some(6), "those with the most coins");
        assert_eq!((made(&vec![10; SIGNED * 3 / 2 - 1]), made(&vec![10; SIGNED * 3 / 2])), (Some(SIGNED), None));
    }

    #[test]
    fn a_proof_of_two_thirds_of_200_relays_is_made_read_and_checked() {
        let relays: Vec<keys::Identity> = (1..=200).map(|seed| keys::Identity::new([seed; 32])).collect();
        let (list, here) = (listed(&relays), Here { relays: &relays, me: None, blocks: vec![BLOCK], proposal: None });
        let mut node = opened(&dir("many"), None, false, 0);
        node.decide(AFTER, 1, 1, list.clone());
        let message = Message { round: 0, said: Said::Second(Some(BLOCK)) };
        for (relay, (name, _)) in relays.iter().zip(&list) {
            let signature = Box::new(relay.vote(&coinbase::wrong::voted(&AFTER, message), [7; 32]));
            node.hears(&Vote { relay: *name, after: AFTER, message, signature }, &here, Instant::now());
        }
        let proof = Final::decode(&node.newest().unwrap().encode()).unwrap();
        let mut late = opened(&dir("many-late"), None, false, 0);
        late.decide(AFTER, 1, 1, list);
        let start = Instant::now();
        assert_eq!((proof.votes.len(), late.proved(&proof, &here)), (134, Proved::Final));
        println!("{} bytes, checked in {:?}", proof.encode().len(), start.elapsed());
    }

    #[test]
    fn two_proofs_of_one_decision_are_kept_and_show_every_relay_that_signed_both() {
        let relays = relays();
        let (list, here) = (listed(&relays), Here { relays: &relays, me: None, blocks: vec![], proposal: None });
        let proof = |block: Id, round: u32, signers: [usize; 3]| {
            let mut proof = Final { after: AFTER, block, round, votes: vec![] };
            let signed = proof.signed();
            proof.votes = signers.map(|at| (list[at].0, Box::new(relays[at].vote(&signed, [7; 32])))).to_vec();
            proof
        };
        let (own, other) = (proof(BLOCK, 0, [0, 1, 2]), proof([6; 64], 0, [1, 2, 3]));
        let dir = dir("splits");
        let mut node = opened(&dir, None, false, 0);
        node.decide(AFTER, 1, 1, list.clone());
        assert_eq!(node.proved(&own, &here), Proved::Final);
        let mut forged = other.clone();
        forged.votes[0].1[9] ^= 1;
        assert_eq!(node.splits(&own, &forged, &list, &here), Proved::Forged);
        assert_eq!(node.splits(&own, &own, &list, &here), Proved::Dropped, "the same block");
        assert!(node.split().is_none());
        assert_eq!(node.splits(&own, &other, &list, &here), Proved::Final);
        assert_eq!(node.splits(&own, &other, &list, &here), Proved::Dropped, "it has the two");
        // Those that signed both, no other; and again after a stop, for what was shown may have reached no block.
        let shown = |node: &mut Voting| {
            node.tick(&here, Instant::now());
            let wrongs = node.out().into_iter().filter_map(|out| match out {
                Out::Wrong(wrong) if wrong.proved() => Some(wrong.name()),
                _ => None,
            });
            wrongs.collect::<Vec<_>>()
        };
        assert_eq!(shown(&mut node), [list[1].0, list[2].0]);
        assert_eq!(shown(&mut node), [[0; 32]; 0], "once");
        let mut again = opened(&dir, None, false, 0);
        assert_eq!(again.split(), Some(&[own.clone(), other]));
        assert_eq!(shown(&mut again), [list[1].0, list[2].0]);
        // No more than so many are kept, the first ones, until no block takes what they prove.
        for height in 100..100 + PAIRS as u64 / (6 * T_SIGNATURE as u64) {
            again.splits.push([own.clone(), own.clone()].map(|proof| Final { after: (height, [1; 64]), ..proof }));
        }
        let later = [&own, &proof([6; 64], 0, [1, 2, 3])].map(|proof| Final { after: (99, [2; 64]), ..proof.clone() });
        assert_eq!(again.splits(&later[0], &later[1], &list, &here), Proved::Dropped, "full");
        again.after.0 = 500 + money::HOLD;
        assert_eq!(again.splits(&later[0], &later[1], &list, &here), Proved::Forged, "looked at again");
        assert_eq!(again.split(), None);
        // The proofs of its final blocks are here again too, for a peer that comes once a cut is over.
        node.decide((8, BLOCK), 2, 2, list.clone());
        let again = opened(&dir, None, false, 0);
        assert_eq!((again.proof(&AFTER.1), again.proof_of(&BLOCK)), (Some(&own), Some(&own)));
        assert!(Voting::open(&dir, [1; 64], 0).proof(&AFTER.1).is_none(), "of another chain");
        // However many files lie there, the newest of this chain are read, as many as are kept.
        for (height, zero) in
            (1_000..=1_000 + PROOFS as u64).map(|height| (height, node.zero)).chain([(9_000, [1; 64])])
        {
            let proof = Final { after: (height, AFTER.1), ..own.clone() };
            whole(&dir.join(FINALS).join(height.to_string()), &zero, std::iter::once(proof.encode())).unwrap();
        }
        std::fs::write(dir.join(FINALS).join("note"), "none").unwrap();
        let read = opened(&dir, None, false, 0).proofs;
        assert_eq!((read.len(), read[0].after.0, read[PROOFS - 1].after.0), (PROOFS, 1_001, 1_000 + PROOFS as u64));
        // Second votes of two rounds are no wrong by themselves: an honest relay may give both.
        let mut node = opened(&self::dir("splits-rounds"), None, false, 0);
        assert_eq!(node.splits(&own, &proof([6; 64], 1, [1, 2, 3]), &list, &here), Proved::Final);
        assert_eq!(shown(&mut node), [[0; 32]; 0]);
    }

    #[test]
    fn a_relay_signs_in_no_decision_it_may_have_signed_in_before() {
        let relays = relays();
        let (list, dir, now) = (listed(&relays), dir("file"), Instant::now());
        let here = Here { relays: &relays, me: Some(0), blocks: vec![BLOCK], proposal: Some(BLOCK) };
        // What it says in a decision's first moment: with the first turn, its proposal and its first vote.
        let says = |node: &mut Voting, after: (u64, Id), time: u64, clock: u64| {
            node.decide(after, time, clock, list.clone());
            node.tick(&here, now);
            let said = |out| if let Out::Say(vote) = out { Some(vote) } else { None };
            node.out().into_iter().filter_map(said).collect::<Vec<_>>()
        };
        let open = |new: bool| opened(&dir, Some(list[0].0), new, 1_000);
        let first = says(&mut open(true), AFTER, 1, 1_000);
        assert_eq!(first.len(), 2, "a relay that never voted votes at once");
        // Started again, it sends in the decision it signed in what it signed there; in any before it, nothing.
        let mut node = open(false);
        assert_eq!(says(&mut node, AFTER, 1, 1_000), first);
        assert_eq!(node.decision.as_ref().map(Decision::rests), Some(vec![]));
        assert_eq!(says(&mut open(false), (6, [1; 64]), 1, 1_000), []);
        assert_eq!(says(&mut open(false), (8, BLOCK), 1, 1_000).len(), 2);
        assert_eq!(says(&mut open(false), AFTER, 1, 1_000), [], "its chain is behind what it signed");
        // A file of another chain says that it signed nothing on this one.
        std::fs::copy(dir.join("votes"), dir.join("kept")).unwrap();
        let mut node = Voting::open(&dir, [1; 64], 1_000);
        assert!(node.relays(list[0].0));
        assert_eq!(says(&mut node, AFTER, 1, 1_000).len(), 2);
        // With no file, or one that cannot be read, it may have signed in any decision named by a block made before its
        // start. A block's time runs ahead of no clock by more than the limit.
        let made = 1_000 + LATER;
        for lost in [None, Some(vec![0; 137])] {
            match &lost {
                None => std::fs::remove_file(dir.join("votes")).unwrap(),
                Some(bytes) => std::fs::write(dir.join("votes"), bytes).unwrap(),
            }
            let mut node = Voting::open(&dir, ZERO, 1_000);
            assert!(!node.relays(list[0].0) && node.unsure());
            assert_eq!(says(&mut node, (9, [3; 64]), made + 1, 1_000), [], "its chain has not caught up");
            node.caught_up(0);
            let passed = LATER + 9;
            node.lost = now.checked_sub(Duration::from_secs(passed)).unwrap();
            assert_eq!(says(&mut node, (10, [4; 64]), made, 1_000 + passed), []);
            let mut set = Voting::open(&dir, ZERO, 1_000);
            set.relays(list[0].0);
            set.caught_up(0);
            assert_eq!(says(&mut set, (11, [5; 64]), made + 1, 90_000), [], "the clock was behind at the start");
            // A clock that is behind, and block 11 coming alone after some peer showed one on it: it is not new. The
            // same if both came at once; with nothing shown on it, it is.
            let slow = |shown: u64, alone: bool| {
                let mut slow = Voting::open(&dir, ZERO, 0);
                slow.relays(list[0].0);
                slow.caught_up(0);
                (slow.lost, slow.since) = (now, made);
                slow.shows(shown);
                slow.moved(11, alone, 1_060);
                slow.since
            };
            assert_eq!([slow(12, true), slow(11, false), slow(11, true)], [made + 60, made + 60, made]);
            // The store lost too, and blocks dated by a clock that ran ahead before.
            let mut ahead = Voting::open(&dir, ZERO, 0);
            ahead.relays(list[0].0);
            ahead.caught_up(5_000);
            ahead.caught_up(9_000);
            assert_eq!(says(&mut ahead, (11, [5; 64]), 5_000 + LATER, 1_000), []);
            assert_eq!(ahead.since, 5_000 + LATER, "taken once");
            assert_eq!(std::fs::read(dir.join("votes")).ok(), lost, "nothing signed, nothing written");
            assert_eq!(says(&mut node, (12, [6; 64]), made + 1, 1_000 + passed).len(), 2);
        }
        // Its own vote in the proof of a decision its file knows nothing of: the file is from an old copy.
        let (mut nodes, heres) = nodes("file-copy", &relays);
        let came = run(&mut nodes, &heres, now, &[]);
        let Out::Final(proof) = &came[4][0] else { panic!("{came:?}") };
        assert!(proof.votes.iter().any(|(relay, _)| *relay == list[0].0));
        never(&dir, &ZERO).unwrap();
        let mut node = open(false);
        node.decide(AFTER, 1, 1_000, list.clone());
        assert_eq!(node.proved(proof, &here), Proved::Final);
        assert_eq!(says(&mut node, (13, [7; 64]), 1_000, 1_000), []);
        assert!(!dir.join("votes").exists() && dir.join("votes.old").exists());
        // A file that cannot be written: nothing is signed.
        let mut node = open(true);
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(says(&mut node, (14, [8; 64]), 1, 1_000), []);
    }
}
