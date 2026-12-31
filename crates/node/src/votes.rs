//! Relays make mined blocks final (spec: "Network", final blocks): one decision after another, each named by the
//! last final block and voted on by the relays bonded at it. This is one node's part in the decision that runs: the
//! votes it takes, what it says if it is one of the relays, the proof it makes of the block that becomes final, and
//! what a relay writes down before it sends a vote.
//!
//! The rules of a decision are `finality`'s. What needs a clock, a key or a file is here.

use coinbase::wrong::{Proof, Votes, Wrong};
use finality::{Act, Decision, Id, Judge, Message, Said, Step};
use forks::Voters;
use hash::{Digest, Tag};
use keys::{T_KEY, T_SIGNATURE};
use peer::{Final, Signed, Vote};
use std::cmp::Reverse;
use std::collections::{BTreeSet, HashMap, VecDeque};
use std::fs::File;
use std::io::{self, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// The wait for a proposal and for each kind of vote in a decision's first round, what each later round adds, and the
/// longest a wait gets.
const PROPOSAL: Duration = Duration::from_millis(if cfg!(test) { 400 } else { 4_000 });
const VOTE: Duration = Duration::from_millis(if cfg!(test) { 200 } else { 2_000 });
const MORE: Duration = Duration::from_millis(if cfg!(test) { 200 } else { 2_000 });
const LONGEST: Duration = Duration::from_secs(if cfg!(test) { 6 } else { 60 });
/// Votes kept of one other relay beside those the decision rests on: in the decision that runs, as many of rounds beyond
/// the next, and of its proposals that wait for their block; and of decisions after it.
const EACH: usize = 64;
const AHEAD: usize = 16;
/// Seconds after a clock's time that a block known by then may be dated at most: as far as a block's time may run ahead
/// of a clock, and a block's time more, in which a node that starts is shown the chains of its peers.
const LATER: u64 = chain::FUTURE_LIMIT + chain::TARGET;
/// Once relays make the blocks, so many final blocks' proofs go into one file. A relay writes each as it comes, any
/// other node so many together: a power cut loses it those since the last. Provisional.
const APART: usize = 60;
/// Where a proof begins in its file: at a multiple of so many bytes, so that writing one touches no page of another's.
const PAGE: usize = 4_096;
/// Final blocks whose proofs are kept for a node that asks: as far back as a node goes by itself.
pub const PROOFS: usize = 288;
/// Bytes of them at most, though the newest always is.
const PROVEN: usize = 100_000_000;
/// The longest file of them that is read: all that are kept, or the one that a message carries, with what each says.
const LONG: u64 = (if PROVEN > link::MOST { PROVEN } else { link::MOST }) as u64 + (1 << 20);
/// The most signatures of a proof that one message between nodes carries, beside what the proof says: 12,878.
const SIGNED: usize = (link::MOST - 1 - 148) / size_of::<[u8; 32 + T_SIGNATURE]>();
/// Bytes of the proofs kept two by two, though the first two always are: who has two thirds could sign a second proof
/// for every block a node still knows the relays of.
const PAIRS: usize = 10_000_000;

/// What the votes ask of the node they run in.
pub trait Chain: Judge {
    /// Whether the block is here and checked, so that `fresh` has its answer.
    fn known(&self, block: &Id) -> bool;
    /// The block a relay proposes in this `round`: the highest of the active chain with a block on it, at the height
    /// votes begin at or above, and above the last final block, or one of its own, which names the round. None while
    /// there is none.
    fn proposal(&self, round: u32) -> Option<Id>;
    /// This relay's signature over the hash of a vote, or none if there is no randomness to sign with.
    fn sign(&self, vote: &Digest) -> Option<[u8; T_SIGNATURE]>;
    /// The lasting key of the relay with this name, if its notice came.
    fn key(&self, relay: &[u8; 32]) -> Option<Box<[u8; T_KEY]>>;
    /// Whether the next block may still take a wrong vote given after the final block of the number `after`: by its
    /// step, for once relays make the blocks a step has many.
    fn punished(&self, after: u64) -> bool;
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
    /// A vote this node's part rests on, for every peer again: one that had no room for it as it came may have now.
    Again(Vote),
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
    /// The decision, once it has begun ([`Voting::may_begin`]).
    decision: Option<Decision>,
    /// The last round in which this node handed on what its part rests on.
    handed: u32,
    /// Whether this relay signs in it.
    voter: bool,
    /// The votes taken in it.
    taken: Vec<Vote>,
    /// Proposals whose block is not here yet, each with its voter's place on the list: at most `EACH` of one.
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
    /// The newest of them that is in a file: the height of its decision and its block.
    filed: (u64, Id),
    /// The file the next goes into, unless that is a new one.
    page: Option<Page>,
    /// Whether the last write of them failed: that is said once, until one succeeds.
    unwritten: bool,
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
    /// Whether the decisions named since the start may be ones it signed in before it: its file may be an old copy.
    old: bool,
    /// Whether it still listens in this decision before it votes, and until when once that has begun.
    listens: bool,
    until: Option<Instant>,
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
        if let Err(e) = renews(dir, &zero) {
            eprintln!("the files of this relay's votes cannot be written: {e}");
        }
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
            handed: 0,
            voter: false,
            taken: Vec::new(),
            waiting: Vec::new(),
            fresh: false,
            proposing: false,
            waits: Vec::new(),
            wrong: Vec::new(),
            done: None,
            ahead: Vec::new(),
            filed: proofs.back().map_or((0, [0; 64]), filed),
            page: None,
            unwritten: false,
            proofs,
            signed: last(&file).and_then(|(_, bytes)| read(&bytes, &zero)),
            lost: Instant::now(),
            since: latest.saturating_add(LATER),
            shown: 0,
            synced: false,
            old: true,
            listens: false,
            until: None,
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

    /// Makes the node the relay with the name `me`, whose key signs the hash of a vote by `sign`. Returns whether it
    /// knows what it signed: its file has its own votes without their signatures, and each is signed again here, in the
    /// same words. If one cannot be, it is as with a file that cannot be read.
    pub fn relays(&mut self, me: [u8; 32], sign: impl Fn(&Digest) -> Option<[u8; T_SIGNATURE]>) -> bool {
        self.me = Some(me);
        let again = |mut vote: Vote| {
            if bare(&vote) {
                *vote.signature = sign(&vote.signed()).filter(|_| vote.relay == me)?;
            }
            Some(vote)
        };
        self.signed = (self.signed.take())
            .and_then(|(after, votes)| Some((after, votes.into_iter().map(again).collect::<Option<_>>()?)));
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
            self.old = false;
        }
        (self.after, self.list, self.decision) = (after, list, None);
        (self.taken, self.waiting, self.waits, self.wrong) = Default::default();
        (self.fresh, self.proposing, self.handed) = (false, false, 0);
        // A relay signs in a decision later than the last it signed in, and goes on in that one with what its file
        // has, its own votes sent again as they were.
        let listed = self.me.is_some_and(|me| self.place(&me).is_some());
        let signed = self.signed.as_ref().filter(|(last, _)| listed && (after.0 > last.0 || after == *last));
        self.voter = signed.is_some();
        (self.listens, self.until) = (self.old && signed.is_some(), None);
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

    /// Has this relay sign nothing in the decision just named, as if it were not on the list. Called right after
    /// [`Voting::decide`], before any vote is heard.
    pub fn abstains(&mut self) {
        self.voter = false;
    }

    /// Keeps the proof of a final block, and drops the oldest beyond what is kept. They are on the disk too, for a node
    /// that was cut off and stopped still to have its side of what follows: each at once, but of relays' blocks, one
    /// each few seconds, a node that is no relay writes [`APART`] at a time and the rest as it stops
    /// ([`Voting::writes`]). One of the same decision as the last, for another block, takes that one's place: the node
    /// goes by this block, and the two are kept as [`Voting::splits`] does. Returns whether this one is on the disk
    /// now.
    pub fn holds(&mut self, proof: Final) -> bool {
        if let Some(other) = self.proofs.pop_back_if(|last| last.after == proof.after && last.block != proof.block) {
            self.pairs(&proof, &other);
        }
        let apart = if self.me.is_none() { full(proof.after.0) } else { 1 };
        let own = filed(&proof);
        if self.proofs.back().is_none_or(|last| filed(last) != own) {
            self.proofs.push_back(proof);
        }
        while self.proofs.len() > PROOFS
            || self.proofs.len() > 1 && self.proofs.iter().map(weight).sum::<usize>() > PROVEN
        {
            self.proofs.pop_front();
        }
        if self.loose().count() >= apart {
            self.writes();
        }
        self.filed == own
    }

    /// The proofs that are in no file yet.
    fn loose(&self) -> impl Iterator<Item = &Final> {
        self.proofs.iter().filter(|proof| proof.after.0 >= self.filed.0 && filed(proof) != self.filed)
    }

    /// Writes the proofs that are in no file yet, each once, after those of the last file or into a new one, which the
    /// height of its first names. Deletes the files whose proofs are all beyond what is kept.
    pub fn writes(&mut self) {
        let loose: Vec<_> = self.loose().collect();
        let (Some(first), Some(last)) = (self.proofs.front(), loose.last()) else { return };
        let (dir, last) = (self.file.with_file_name(FINALS), filed(last));
        match adds(&dir, &self.zero, self.page, &loose) {
            Ok(page) => (self.page, self.filed, self.unwritten) = (Some(page), last, false),
            Err(e) => {
                if !std::mem::replace(&mut self.unwritten, true) {
                    eprintln!("the proofs of final blocks cannot be written down: {e}");
                }
                self.page = None;
                return;
            }
        }
        let mut files = numbered(&dir);
        files.sort_unstable();
        for two in files.windows(2).filter(|two| two[1].0 <= first.after.0) {
            let _ = std::fs::remove_file(dir.join(two[0].0.to_string()));
        }
    }

    /// Takes the proof of this node's last final block, by the relays `list` of its decision, where it had none.
    pub fn regains(&mut self, proof: &Final, list: &Voters, chain: &impl Chain) -> Proved {
        let held = holds(proof, list, chain);
        if held == Proved::Final {
            self.holds(proof.clone());
        }
        held
    }

    /// Takes in the proof kept with the chain's last final block, if it is later than those read from the folder: what
    /// was final after their last file is shown to a peer by that one alone.
    pub fn knows(&mut self, proof: Final) {
        if self.proofs.back().is_none_or(|last| last.after.0 < proof.after.0) {
            self.holds(proof);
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

    /// The decision that runs, once it has begun: what it says of rounds and turns is asked there.
    #[must_use]
    pub fn decision(&self) -> Option<&Decision> {
        self.decision.as_ref()
    }

    /// The relays of the decision that runs: their keys are needed until it is over, bonded or not.
    pub fn relays_of(&self) -> impl Iterator<Item = [u8; 32]> {
        self.list.iter().map(|(name, _)| *name)
    }

    /// The proposals kept of the decision that runs, in the order they came.
    pub fn proposals(&self) -> impl Iterator<Item = &Vote> {
        self.taken.iter().filter(|vote| matches!(vote.message.said, Said::Proposal(..)))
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

    /// Of the votes of the relay `name` kept here, the one of the latest decision and round, whichever came last: an old
    /// copy of its file lacks that one before any other.
    #[must_use]
    pub fn of(&self, name: &[u8; 32]) -> Option<Vote> {
        let theirs = self.taken.iter().chain(&self.ahead).filter(|vote| vote.relay == *name);
        theirs.max_by_key(|vote| (vote.after.0, vote.message)).cloned()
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
                || alike.filter(|other| like(&other.message)).count() >= 2 && !self.completes(vote)
        };
        let Some(key) = chain.key(&vote.relay).filter(|_| !full) else { return Heard::Dropped };
        // The signature last: it is the work.
        if !keys::vote_verify(&key, &vote.signed(), &vote.signature) {
            return Heard::Forged;
        }
        // It signed this, and its file does not have it. Where the chain is behind the file, it may well have it.
        let same = |other: &Vote| other.relay == vote.relay && other.message == vote.message;
        let lacks = |(last, votes): &Signings| vote.after.0 > last.0 || vote.after == *last && !votes.iter().any(same);
        if Some(vote.relay) == self.me && self.signed.as_ref().is_some_and(lacks) {
            self.disowns();
        }
        if ahead {
            self.ahead.push(vote.clone());
            return Heard::Kept;
        }
        self.blames(vote, chain);
        self.keeps(vote.clone());
        if self.decision.is_none() {
            if !self.may_begin(chain) || self.listening(now) {
                return Heard::New;
            }
            self.begins(chain, now);
        }
        match vote.message.said {
            Said::Proposal(block, None) if !chain.known(&block) => self.waits_for(from, vote.message),
            _ => self.does(|decision| decision.heard(from, vote.message, chain), chain, now),
        }
        Heard::New
    }

    /// Whether this vote makes two thirds for its block with those taken: then it counts even as its relay's third of a
    /// kind in the round, for others may be bound by those.
    fn completes(&self, vote: &Vote) -> bool {
        let Message { round, said } = vote.message;
        let like = std::mem::discriminant(&said);
        let same = |of: Message| {
            of.round == round && std::mem::discriminant(&of.said) == like && of.said.block() == said.block()
        };
        let names: BTreeSet<_> = self.taken.iter().filter(|held| same(held.message)).map(|held| held.relay).collect();
        let names = names.into_iter().chain([vote.relay]).collect();
        !matches!(said, Said::Proposal(..)) && said.block().is_some() && self.over(2, &names)
    }

    /// Whether these relays have more than so many thirds of the decision's coins.
    fn over(&self, thirds: u128, names: &BTreeSet<[u8; 32]>) -> bool {
        let coins = |all: bool| {
            let of = self.list.iter().filter(|(name, _)| all || names.contains(name));
            of.map(|(_, coins)| u128::from(*coins)).sum::<u128>()
        };
        3 * coins(false) > thirds * coins(true)
    }

    /// The relay whose turn it is to propose in a round of the decision.
    #[must_use]
    pub fn turn(&self, round: u32) -> Option<[u8; 32]> {
        (!self.list.is_empty()).then(|| self.list[finality::turn(round, self.list.len())].0)
    }

    /// Whether there is a reason to decide: a block to propose, or one proposed in the first two rounds by the relay with
    /// the turn that this one would vote for; or votes of relays with more than a third of the coins, one of which is
    /// honest and had a reason. Else a single relay's vote would have the rounds run while there is nothing to decide.
    /// Until then the votes that come are kept. A relay whose file has votes of this decision goes on.
    fn may_begin(&self, chain: &impl Chain) -> bool {
        let good = |vote: &Vote| match vote.message {
            Message { round: round @ 0..=1, said: Said::Proposal(block, None) } => {
                self.turn(round) == Some(vote.relay) && chain.known(&block) && chain.fresh(&block, round)
            }
            _ => false,
        };
        let goes_on = self.voter && self.signed.as_ref().is_some_and(|(last, _)| *last == self.after);
        goes_on
            || chain.proposal(0).is_some()
            || self.taken.iter().any(good)
            || self.over(1, &self.taken.iter().map(|vote| vote.relay).collect())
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
        self.splits.retain(|[old, _]| chain.punished(old.after.0));
        if !self.lacks(other) || own.after != other.after || own.block == other.block {
            return Proved::Dropped;
        }
        let held = holds(other, list, chain);
        if held == Proved::Final {
            self.pairs(own, other);
        }
        held
    }

    /// Whether there is room for two proofs, and none are here of the decision that `proof` is of.
    fn lacks(&self, proof: &Final) -> bool {
        self.splits.iter().flatten().map(weight).sum::<usize>() < PAIRS
            && self.splits.iter().all(|[own, _]| own.after != proof.after)
    }

    /// Keeps two proofs that hold, for different blocks after the same one: that of the block the node goes by first.
    fn pairs(&mut self, own: &Final, other: &Final) {
        if !self.lacks(own) {
            return;
        }
        let two = [own.clone(), other.clone()];
        self.owed.extend(both(&two));
        self.splits.push(two);
        let proofs = self.splits.iter().flatten().map(Final::encode);
        if let Err(e) = whole(&self.file.with_file_name(SPLITS), &self.zero, proofs) {
            eprintln!("two blocks final after one, and their proofs cannot be written down: {e}");
        }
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
            self.disowns();
        }
        self.done = Some(proof.clone());
        self.out.push(Out::Final(proof.clone()));
    }

    /// What the time `now` brings: the decision's beginning once a block may be proposed, the proposals whose
    /// block has come, this relay's proposal, and the waits that are over.
    pub fn tick(&mut self, chain: &impl Chain, now: Instant) {
        for (relay, votes) in std::mem::take(&mut self.owed) {
            match chain.key(&relay) {
                Some(key) => self.shows_wrong(Wrong { key, proof: Proof::Votes(votes) }, chain),
                None => self.owed.push((relay, votes)),
            }
        }
        if self.done.is_some() || self.list.is_empty() {
            return;
        }
        if self.decision.is_none() {
            if !self.may_begin(chain) || self.listening(now) {
                return;
            }
            self.begins(chain, now);
        }
        // Each act is done before the next word is heard: a vote is written with what it rests on, and nothing later.
        let here = |(_, message): &(usize, Message)| match message.said {
            Said::Proposal(block, _) => chain.known(&block),
            _ => true,
        };
        let (here, waiting): (Vec<_>, Vec<_>) = std::mem::take(&mut self.waiting).into_iter().partition(here);
        self.waiting = waiting;
        for (from, message) in here {
            self.does(|decision| decision.heard(from, message, chain), chain, now);
        }
        if std::mem::take(&mut self.fresh) {
            // Together, votes that make two thirds for a block all count, which one by one they may not have: a
            // round this node was not yet in, or a relay's third of a kind.
            let place = |relay: &[u8; 32]| self.list.iter().position(|(name, _)| name == relay);
            let all: Vec<(usize, Message)> =
                self.taken.iter().filter_map(|vote| Some((place(&vote.relay)?, vote.message))).collect();
            self.does(|decision| decision.handed(&all, chain), chain, now);
        }
        let (over, waits): (Vec<_>, Vec<_>) =
            std::mem::take(&mut self.waits).into_iter().partition(|(at, ..)| *at <= now);
        self.waits = waits;
        for (_, round, step) in over {
            self.does(|decision| decision.waited(round, step, chain), chain, now);
        }
        let again = self.proposes(chain);
        self.acts(again, chain, now);
        // Each round that ends with nothing final: a peer may have passed over a vote that counts there only now.
        let round = self.decision.as_ref().map_or(0, Decision::round);
        if round > self.handed && self.done.is_none() {
            self.handed = round;
            self.out.extend(self.rests().into_iter().map(Out::Again));
        }
    }

    /// Has the decision do this, and does what it answers.
    fn does(&mut self, what: impl FnOnce(&mut Decision) -> Vec<Act>, chain: &impl Chain, now: Instant) {
        let acts = self.decision.as_mut().map(what);
        self.acts(acts.unwrap_or_default(), chain, now);
    }

    fn place(&self, relay: &[u8; 32]) -> Option<usize> {
        self.list.iter().position(|(name, _)| name == relay)
    }

    /// A vote as the decision has it: its voter's place on the list, and what is said.
    fn said(&self, vote: &Vote) -> Option<(usize, Message)> {
        Some((self.place(&vote.relay)?, vote.message))
    }

    /// Whether this relay only listens yet: one round long (provisional) in a decision named by a block it could have
    /// seen before its start, that its file has too. Were the file an old copy, what it signed here may still come from a
    /// peer.
    fn listening(&mut self, now: Instant) -> bool {
        self.listens = self.listens && now < *self.until.get_or_insert(now + PROPOSAL + 2 * VOTE);
        self.listens
    }

    /// The file is an old copy: it is put aside, and the relay is as one that has none.
    fn disowns(&mut self) {
        for file in both_files(&self.file) {
            let _ = std::fs::rename(&file, file.with_extension("old"));
        }
        (self.signed, self.lost, self.voter) = (None, Instant::now(), false);
        (self.listens, self.old, self.decision) = (false, true, None);
        (self.waits, self.proposing) = Default::default();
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
        // It passes over the proposals among them: they are heard at the next turn, as those whose block has come.
        for vote in self.taken.clone() {
            if let (Said::Proposal(..), Some(from)) = (vote.message.said, self.place(&vote.relay)) {
                self.waits_for(from, vote.message);
            }
        }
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
        let Some(decision) = self.decision.as_mut() else { return Vec::new() };
        let Some(block) = chain.proposal(decision.round()) else { return Vec::new() };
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
        if let Err(e) = write(&self.file, &self.zero, &signed, Some(me)) {
            eprintln!(
                "this relay's vote cannot be written down: {e}; it votes no more until the next block is final or it is \
                 started again"
            );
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

    /// Keeps the proposal of the voter at place `from` until its block is here. Of more than `EACH` of one voter that of
    /// the earliest round gone by goes, or if none is gone by that of the round furthest on: a relay may sign them for
    /// any number of rounds, and pushes out none but its own.
    fn waits_for(&mut self, from: usize, message: Message) {
        if self.waiting.contains(&(from, message)) {
            return;
        }
        self.waiting.push((from, message));
        let now = self.decision.as_ref().map_or(0, Decision::round);
        let goes = |round: u32| if round < now { (true, u32::MAX - round) } else { (false, round) };
        let theirs = self.waiting.iter().enumerate().filter(|(_, (of, _))| *of == from);
        if theirs.clone().count() > EACH
            && let Some((at, _)) = theirs.max_by_key(|(_, (_, message))| goes(message.round))
        {
            self.waiting.remove(at);
        }
    }

    /// Shows a relay whose new vote is against one of its kept: once a decision.
    fn blames(&mut self, vote: &Vote, chain: &impl Chain) {
        let other = self.taken.iter().find(|held| held.relay == vote.relay && held.message.against(vote.message));
        let (Some(other), false, Some(key)) = (other, self.wrong.contains(&vote.relay), chain.key(&vote.relay)) else {
            return;
        };
        let said = [(other.message, other.signature.clone()), (vote.message, vote.signature.clone())];
        self.wrong.push(vote.relay);
        self.shows_wrong(Wrong { key, proof: Proof::Votes(Votes { after: self.after, said }) }, chain);
    }

    /// Hands out what shows a relay's wrong, written down first: the last of each relay, while a block may take it.
    fn shows_wrong(&mut self, wrong: Wrong, chain: &impl Chain) {
        self.wrongs.retain(|old| old.name() != wrong.name() && chain.punished(after(old)));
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
    write(&dir.join("votes"), zero, &NEVER, None)
}

/// Writes in `dir` the two files of a relay whose key was made when there was one, without a hash, if that one says that it
/// never signed, on this chain or on one before it: no program that wrote it had relays vote. Not where anything is
/// there that only a later program makes, or the old file may be a copy put back. Whether it did.
///
/// # Errors
/// If they cannot be written.
pub fn renews(dir: &Path, zero: &Id) -> io::Result<bool> {
    let old = std::fs::read(dir.join("votes")).is_ok_and(|bytes| bytes.len() == 136 && bytes[64..] == [0; 72]);
    let renews = old && !["votes2", "votes.old", "votes2.old", FINALS].iter().any(|file| dir.join(file).exists());
    if renews { never(dir, zero).map(|()| true) } else { Ok(false) }
}

/// What a relay last signed: the decision, and the votes it rested on there as it signed, its own among them.
type Signings = ((u64, Id), Vec<Vote>);

/// That of one that never signed: no decision is named by such a block.
const NEVER: Signings = ((0, [0; 64]), Vec::new());

/// Where a vote's signature lies in its bytes, after its relay's name.
const SIGNATURE: std::ops::Range<usize> = 32..32 + T_SIGNATURE;

/// Whether a vote is as a relay's file has its own: without the signature.
fn bare(vote: &Vote) -> bool {
    *vote.signature == [0; T_SIGNATURE]
}

/// What a relay's file says after the first block of its chain, each vote after its length, its own without their
/// signatures ([`Voting::relays`]); a file from before that has those too.
fn read(mut b: &[u8], zero: &Id) -> Option<Signings> {
    let b = &mut b;
    if tx::take::<64>(b)? != zero {
        return Some(NEVER);
    }
    let after = (u64::from_le_bytes(*tx::take(b)?), *tx::take(b)?);
    let mut votes = Vec::new();
    while !b.is_empty() {
        let mut vote = part(b)?.to_vec();
        if vote.len() < SIGNATURE.end {
            let at = SIGNATURE.start.min(vote.len());
            vote.splice(at..at, [0; T_SIGNATURE]);
        }
        votes.push(Vote::decode(&vote).filter(|vote| vote.after == after)?);
    }
    Some((after, votes))
}

/// Beside the votes' file: the file of two proofs each that different blocks are final after the same one, that of the
/// relays shown by two votes, and the folder of the last final blocks' proofs, one or more a file.
const SPLITS: &str = "splits";
const WRONGS: &str = "wrongs";
const FINALS: &str = "finals";

/// The newest proofs in the folder `dir`, oldest first: as many as are kept, whatever else lies there. One file is read
/// at a time, and none longer than those kept can be.
fn finals(dir: &Path, zero: &Id) -> VecDeque<Final> {
    let mut files = numbered(dir);
    files.retain(|(_, len)| *len <= LONG);
    files.sort_unstable();
    let (mut kept, mut held) = (VecDeque::new(), 0);
    for (first, _) in files.iter().rev() {
        for proof in records(&dir.join(first.to_string()), zero).into_iter().rev() {
            // One written again after a write that failed is in two files.
            if kept.front().is_some_and(|next: &Final| next.after.0 <= proof.after.0) {
                continue;
            }
            held += weight(&proof);
            if kept.len() == PROOFS || held > PROVEN && !kept.is_empty() {
                return kept;
            }
            kept.push_front(proof);
        }
    }
    kept
}

/// A file of proofs: the height of its first, which names it, how many it has, and where the next begins.
#[derive(Clone, Copy)]
struct Page {
    first: u64,
    count: usize,
    end: usize,
}

/// How many proofs a file has at most, the first being of the decision at `height`.
fn full(height: u64) -> usize {
    if money::relays_make(height) { APART } else { 1 }
}

/// What tells a proof from another: the height of its decision and its block.
fn filed(proof: &Final) -> (u64, Id) {
    (proof.after.0, proof.block)
}

/// Writes `proofs` into files of the folder `dir`, on from `page` where that has room, and returns where the next goes.
/// Each is on the disk before this returns, after a hash of it with the first block of its chain, `zero`, and its length:
/// one that a power cut broke off is told by that, and those before it are as they were.
fn adds(dir: &Path, zero: &Id, page: Option<Page>, proofs: &[&Final]) -> io::Result<Page> {
    std::fs::create_dir_all(dir)?;
    let mut page = page.unwrap_or(Page { first: 0, count: usize::MAX, end: 0 });
    let mut proofs = proofs.iter().map(|proof| (proof.after.0, proof.encode())).peekable();
    while let Some((height, said)) = proofs.peek() {
        let fits = |page: &Page, said: &[u8]| {
            page.count < full(page.first) && (page.end + said.len() + PAGE) as u64 <= LONG || page.count == 0
        };
        if !fits(&page, said) {
            page = Page { first: *height, count: 0, end: 0 };
        }
        let (start, mut bytes) = (page.end, Vec::new());
        while let Some((_, said)) = proofs.next_if(|(_, said)| fits(&page, said)) {
            bytes.extend(hash::hash(Tag::Kept, &[zero, &said]));
            bytes.extend(u32::try_from(said.len()).map_err(io::Error::other)?.to_le_bytes());
            bytes.extend(said);
            bytes.resize(bytes.len().next_multiple_of(PAGE), 0);
            (page.count, page.end) = (page.count + 1, start + bytes.len());
        }
        let file = dir.join(page.first.to_string());
        let mut file = File::options().write(true).create(true).truncate(start == 0).open(file)?;
        file.seek(SeekFrom::Start(start as u64))?;
        file.write_all(&bytes)?;
        file.sync_all()?;
        // Here a new file's name is on the disk only once its folder is, and the folder's once that it lies in is.
        #[cfg(unix)]
        if start == 0 {
            for dir in [Some(dir), dir.parent()].into_iter().flatten() {
                File::open(dir)?.sync_all()?;
            }
        }
    }
    Ok(page)
}

/// The proofs of a file [`adds`] wrote for the chain that starts with the block `zero`, up to the first that is not whole.
/// One from before begins with that block, and has one proof.
fn records(file: &Path, zero: &Id) -> Vec<Final> {
    let bytes = std::fs::read(file).unwrap_or_default();
    if bytes.starts_with(zero) {
        return parts(file, zero).iter().filter_map(|bytes| Final::decode(bytes)).collect();
    }
    let mut at = 0;
    let next = || {
        let mut b = bytes.get(at..)?;
        let sum = tx::take::<64>(&mut b)?;
        let said = part(&mut b)?;
        at = (at + 68 + said.len()).next_multiple_of(PAGE);
        Final::decode(said).filter(|_| hash::hash(Tag::Kept, &[zero, said]) == *sum)
    };
    std::iter::from_fn(next).collect()
}

/// The files of proofs in the folder `dir`: the height each is named by, and its length.
fn numbered(dir: &Path) -> Vec<(u64, u64)> {
    let files = std::fs::read_dir(dir).into_iter().flatten().flatten();
    files.filter_map(|file| Some((file.file_name().to_str()?.parse().ok()?, file.metadata().ok()?.len()))).collect()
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

/// The two files of what a relay signed last. They are written in turn and never renamed: a new name is on the disk for
/// sure only on some systems, and with the old one back after a power cut a relay could sign against itself. The folder is
/// not synced as the two are first made, so a power cut may lose one: then none is read, and the relay votes only in a
/// decision named by a block made since.
fn both_files(file: &Path) -> [PathBuf; 2] {
    [file.to_path_buf(), file.with_file_name("votes2")]
}

/// The count of a votes' file and what it says, if it was written whole.
fn counted(bytes: &[u8]) -> Option<(u64, &[u8])> {
    let (sum, rest) = bytes.split_first_chunk::<64>()?;
    let (count, said) = rest.split_first_chunk::<8>()?;
    (hash::hash(Tag::Kept, &[rest]) == *sum).then(|| (u64::from_le_bytes(*count), said))
}

/// The later of the two files that is whole. None unless both are there: the one that is gone may be the later. One
/// that is not whole was being written, and that vote never left.
fn last(file: &Path) -> Option<(u64, Vec<u8>)> {
    let [one, other] = both_files(file).map(|file| std::fs::read(file).ok());
    let whole = [one?, other?].into_iter().filter_map(|bytes| counted(&bytes).map(|(at, said)| (at, said.to_vec())));
    whole.max_by_key(|(at, _)| *at)
}

/// Writes the votes' file, over the earlier of the two: a vote leaves only after. Where one is not there both are
/// written. One that is there and cannot be read may be the later: then neither is touched. Those of the relay `me` go
/// in without their signatures, which its key makes again.
fn write(file: &Path, zero: &Id, (after, votes): &Signings, me: Option<[u8; 32]>) -> io::Result<()> {
    let mut said = [&zero[..], &after.0.to_le_bytes(), &after.1].concat();
    for of in votes {
        let mut vote = of.encode();
        if Some(of.relay) == me {
            vote.drain(SIGNATURE);
        }
        said.extend(u32::try_from(vote.len()).map_err(io::Error::other)?.to_le_bytes());
        said.extend(vote);
    }
    let held = |file: PathBuf| match std::fs::read(&file) {
        Ok(bytes) => Ok((true, counted(&bytes).map(|(count, _)| count), file)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok((false, None, file)),
        Err(e) => Err(e),
    };
    let [one, other] = both_files(file).map(held);
    let mut files = [one?, other?];
    files.sort_by_key(|(there, count, _)| (*there, *count));
    let (all, last) = (files[0].0, files.iter().filter_map(|(_, count, _)| *count).max().unwrap_or(0));
    for ((.., file), at) in files.iter().zip(last + 1..).take(if all { 1 } else { 2 }) {
        let rest = [&at.to_le_bytes()[..], &said].concat();
        let mut made = File::options().write(true).create(true).truncate(false).open(file)?;
        made.write_all(&[&hash::hash(Tag::Kept, &[&rest])[..], &rest].concat())?;
        made.set_len(64 + rest.len() as u64)?;
        made.sync_all()?;
    }
    Ok(())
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

    /// What signs as the relay `me` of [`relays`], in the same way each time.
    fn by(me: [u8; 32]) -> impl Fn(&Digest) -> Option<[u8; T_SIGNATURE]> {
        let relay = relays().into_iter().find(|relay| keys::node_name(relay.key()) == me);
        move |vote| Some(relay.as_ref()?.vote(vote, [7; 32]))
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
        /// The lowest final block a wrong vote after which is punished yet.
        punished: u64,
    }

    impl Judge for Here<'_> {
        fn fresh(&self, block: &Id, _: u32) -> bool {
            self.blocks.contains(block)
        }
    }

    impl Chain for Here<'_> {
        fn known(&self, block: &Id) -> bool {
            self.blocks.contains(block)
        }

        fn proposal(&self, _: u32) -> Option<Id> {
            self.proposal
        }

        fn sign(&self, vote: &Digest) -> Option<[u8; T_SIGNATURE]> {
            Some(self.relays[self.me?].vote(vote, [7; 32]))
        }

        fn key(&self, relay: &[u8; 32]) -> Option<Box<[u8; T_KEY]>> {
            let named = self.relays.iter().find(|identity| keys::node_name(identity.key()) == *relay);
            named.map(|identity| Box::new(*identity.key()))
        }

        fn punished(&self, after: u64) -> bool {
            after >= self.punished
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
        assert!(me.is_none_or(|me| node.relays(me, by(me))));
        node
    }

    /// Each relay's part and that of a node with no bond, all at one decision, and what each has of the chain.
    fn nodes<'a>(name: &str, relays: &'a [keys::Identity]) -> (Vec<Voting>, Vec<Here<'a>>) {
        let names = listed(relays).into_iter().map(|(name, _)| Some(name)).chain([None]);
        let node = |(at, me)| {
            let mut node = opened(&dir(&format!("{name}-{at}")), me, true, 0);
            // As if it had run for some time: its file is no old copy.
            node.old = false;
            assert_eq!(node.decide(AFTER, 1, 1, listed(relays)), []);
            let here = Here { relays, me: me.map(|_| at), blocks: vec![BLOCK], proposal: Some(BLOCK), punished: 0 };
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
                        Out::Say(vote) | Out::Again(vote) if !silent.contains(&at) => said.push((at, vote)),
                        Out::Say(_) | Out::Again(_) => {}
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

    /// The block two relays propose, the second in the round after, comes only in that round: it is heard, however many
    /// proposals of rounds to come wait for blocks that never come.
    #[test]
    fn proposals_of_rounds_far_on_fill_no_memory_and_push_out_none_of_a_round_near() {
        let relays = relays();
        let (list, (mut nodes, mut heres)) = (listed(&relays), nodes("waits", &relays));
        let (node, here, now) = (&mut nodes[2], &mut heres[2], Instant::now());
        let vote = |relay: usize, round: u32, said: Said| {
            let message = Message { round, said };
            let signature = Box::new(relays[relay].vote(&coinbase::wrong::voted(&AFTER, message), [7; 32]));
            Vote { relay: list[relay].0, after: AFTER, message, signature }
        };
        let (late, never) = (Said::Proposal([6; 64], None), Said::Proposal([7; 64], None));
        let many = 3 * u32::try_from(EACH).unwrap();
        for relay in [0, 1] {
            let far = (0..many).map(|round| u32::MAX - round);
            far.for_each(|round| _ = node.hears(&vote(relay, round, never), &*here, now));
            node.hears(&vote(relay, u32::try_from(relay).unwrap(), late), &*here, now);
            let near = (0..many).map(|round| 100 + round);
            near.for_each(|round| _ = node.hears(&vote(relay, round, never), &*here, now));
            let theirs = node.waiting.iter().filter(|(from, _)| *from == relay).count();
            assert!(theirs <= EACH, "{theirs} wait of one relay");
        }
        for relay in [0, 3] {
            assert_eq!(node.hears(&vote(relay, 1, Said::First(None, None)), &*here, now), Heard::New);
        }
        node.out();
        here.blocks.push([6; 64]);
        node.tick(&*here, now);
        // A round begins here too, so what the node rests on goes out again beside its new vote.
        let new: Vec<Out> = node.out().into_iter().filter(|out| !matches!(out, Out::Again(_))).collect();
        let [Out::Say(vote)] = &new[..] else { panic!("{new:?}") };
        assert_eq!(vote.message, Message { round: 1, said: Said::First(Some([6; 64]), None) });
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
        let (list, here) =
            (listed(&relays), Here { relays: &relays, me: None, blocks: vec![BLOCK], proposal: None, punished: 0 });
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
        let (list, here) =
            (listed(&relays), Here { relays: &relays, me: None, blocks: vec![], proposal: None, punished: 0 });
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
        let late = Here { relays: &relays, me: None, blocks: vec![], proposal: None, punished: 1 << 20 };
        assert_eq!(again.splits(&later[0], &later[1], &list, &late), Proved::Forged, "looked at again");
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
        // The one kept with the chain counts if it is later, and only then.
        let mut later = opened(&dir, None, false, 0);
        for (height, newest) in [(1_200, 1_000 + PROOFS as u64), (1_400, 1_400)] {
            later.knows(Final { after: (height, AFTER.1), ..own.clone() });
            assert_eq!(later.newest().map(|proof| proof.after.0), Some(newest));
        }
        // Second votes of two rounds are no wrong by themselves: an honest relay may give both.
        let mut node = opened(&self::dir("splits-rounds"), None, false, 0);
        assert_eq!(node.splits(&own, &proof([6; 64], 1, [1, 2, 3]), &list, &here), Proved::Final);
        assert_eq!(shown(&mut node), [[0; 32]; 0]);
    }

    /// Of relays' blocks a node writes the proofs many at a time, and as it stops the rest; a start after a power cut
    /// has all but those since the last file. The files whose proofs are no longer kept go, and only those.
    #[cfg(feature = "relay-blocks")]
    #[test]
    fn the_proofs_of_relays_blocks_are_written_many_at_a_time_and_as_a_node_stops() {
        let dir = dir("many");
        let proof = |height: u64| {
            let mut block = [0; 64];
            block[..8].copy_from_slice(&height.to_le_bytes());
            Final { after: (height, [1; 64]), block, round: 0, votes: vec![([2; 32], Box::new([3; T_SIGNATURE]))] }
        };
        let from = money::RELAYS_FROM;
        let read = || {
            let read = opened(&dir, None, false, 0).proofs;
            assert!(read.iter().zip(read.iter().skip(1)).all(|(one, next)| one.after.0 + 1 == next.after.0));
            (read[0].after.0, read[read.len() - 1].after.0)
        };
        let mut node = opened(&dir, None, true, 0);
        // The last before relays make them has a file of its own, as all before it.
        for height in from - 1..from + 130 {
            node.holds(proof(height));
        }
        assert_eq!(read(), (from - 1, from + 119), "a power cut");
        node.writes();
        node.writes();
        assert_eq!(read(), (from - 1, from + 129), "a stop");
        assert_eq!(numbered(&dir.join(FINALS)).len(), 4);
        let mut node = opened(&dir, None, false, 0);
        for height in from + 130..from + 610 {
            node.holds(proof(height));
        }
        assert_eq!(read(), (from + 610 - PROOFS as u64, from + 609));
        let mut files: Vec<u64> = numbered(&dir.join(FINALS)).into_iter().map(|(last, _)| last).collect();
        files.sort_unstable();
        assert_eq!(files, [310, 370, 430, 490, 550].map(|first| from + first));
    }

    /// A relay's proofs of its own blocks are each on the disk as they come, once: those of a file stay as they are
    /// while the next is written. A cut in the middle of one, the first of its file too, loses that one alone.
    #[cfg(feature = "relay-blocks")]
    #[test]
    fn a_relay_writes_each_proof_once_and_a_power_cut_in_one_leaves_those_before_it() {
        let dir = dir("each");
        let proof = |height: u64| {
            let mut block = [0; 64];
            block[..8].copy_from_slice(&height.to_le_bytes());
            Final { after: (height, [1; 64]), block, round: 0, votes: vec![([2; 32], Box::new([3; T_SIGNATURE]))] }
        };
        let (from, me) = (money::RELAYS_FROM, Some([2; 32]));
        let read = || opened(&dir, None, false, 0).proofs.iter().map(|proof| proof.after.0).collect::<Vec<_>>();
        let file = |first: u64| dir.join(FINALS).join(first.to_string());
        let mut node = opened(&dir, me, true, 0);
        for height in from..from + 3 {
            let before = std::fs::read(file(from)).unwrap_or_default();
            assert!(node.holds(proof(height)) && node.holds(proof(height)), "on the disk before this is over");
            let after = std::fs::read(file(from)).unwrap();
            assert!(after.starts_with(&before) && after.len() == before.len() + 2 * PAGE);
            assert_eq!(read(), (from..=height).collect::<Vec<_>>());
        }
        assert_eq!(numbered(&dir.join(FINALS)), [(from, 6 * PAGE as u64)]);
        let whole = std::fs::read(file(from)).unwrap();
        // However much of the third got there, and whatever stands in the place of the rest.
        for cut in [4 * PAGE + 1, 4 * PAGE + 64, 5 * PAGE, 5 * PAGE + 600] {
            std::fs::write(file(from), &whole[..cut]).unwrap();
            assert_eq!(read(), [from, from + 1]);
            std::fs::write(file(from), [&whole[..cut], &vec![0; whole.len() - cut]].concat()).unwrap();
            assert_eq!(read(), [from, from + 1]);
        }
        // It comes again after the start, and goes into a file of its own; there a cut takes the whole file.
        let mut node = opened(&dir, me, false, 0);
        assert!(node.holds(proof(from + 2)));
        assert_eq!(read(), [from, from + 1, from + 2]);
        std::fs::write(file(from + 2), &whole[..70]).unwrap();
        assert_eq!(read(), [from, from + 1]);
        let mut node = opened(&dir, me, false, 0);
        assert!(node.holds(proof(from + 2)) && node.holds(proof(from + 3)));
        assert_eq!(read(), [from, from + 1, from + 2, from + 3]);
        // Another block final after the same one takes its place, also after a start, and the two are kept.
        let other = Final { block: [9; 64], ..proof(from + 3) };
        assert!(node.holds(other.clone()) && node.split() == Some(&[other.clone(), proof(from + 3)]));
        let node = opened(&dir, me, false, 0);
        assert!(node.proof_of(&other.block) == Some(&other) && node.proof_of(&proof(from + 3).block).is_none());
        assert!(node.split().is_some());
        // Where nothing can be written it hears that too. What was missed goes down with the next, in a file of its
        // own: a write that failed may have left part of itself at the end of the one before.
        let mut node = opened(&dir, me, false, 0);
        assert!(node.holds(proof(from + 4)) && file(from + 4).exists());
        std::fs::rename(dir.join(FINALS), dir.join("aside")).unwrap();
        std::fs::write(dir.join(FINALS), "no folder").unwrap();
        assert!(!node.holds(proof(from + 5)));
        std::fs::remove_file(dir.join(FINALS)).unwrap();
        std::fs::rename(dir.join("aside"), dir.join(FINALS)).unwrap();
        assert!(node.holds(proof(from + 6)) && file(from + 5).exists() && !file(from + 6).exists());
        assert_eq!(read(), (from..from + 7).collect::<Vec<_>>());
    }

    /// A relay that signs nothing in the decision that runs is handed a proof of a later one, which that begins here
    /// without a word of who votes in it. The clock and the others' votes bring nothing it would sign before the next is
    /// named; in that one it signs again.
    #[test]
    fn a_relay_that_signs_nothing_signs_nothing_where_a_proof_leaves_decisions_out() {
        let (relays, start) = (relays(), Instant::now());
        let (list, (mut nodes, heres)) = (listed(&relays), nodes("abstains", &relays));
        let (me, here) = (&mut nodes[0], &heres[0]);
        me.abstains();
        let vote = |by: usize, after: (u64, Id), said: Said| {
            let message = Message { round: 0, said };
            let signature = Box::new(relays[by].vote(&coinbase::wrong::voted(&after, message), [7; 32]));
            Vote { relay: list[by].0, after, message, signature }
        };
        let waits = |me: &mut Voting| {
            (0..4).for_each(|wait| me.tick(here, start + LONGEST * wait));
            me.out()
        };
        for by in 1..4 {
            assert_eq!(me.hears(&vote(by, AFTER, Said::First(Some(BLOCK), None)), here, start), Heard::New);
        }
        assert_eq!(waits(me), [], "it counts, and says nothing");
        let later = (AFTER.0 + 3, [3; 64]);
        let votes = (1..4).map(|by| vote(by, later, Said::Second(Some([4; 64]))));
        let votes = votes.map(|vote| (vote.relay, vote.signature)).collect();
        let proof = Final { after: later, block: [4; 64], round: 0, votes };
        assert_eq!(me.skips(&proof, 1, 1, list.clone(), here), Proved::Final);
        me.hears(&vote(1, later, Said::First(Some(BLOCK), None)), here, start);
        assert_eq!(waits(me), [Out::Final(proof)]);
        assert!(me.of(&list[0].0).is_none() && me.voted().is_none());
        assert_eq!(me.signed, Some(NEVER), "nor did it write anything down");
        me.decide((later.0 + 1, [4; 64]), 1, 1, list.clone());
        assert!(matches!(waits(me)[..], [Out::Say(_), ..]));
        // A vote of its own that its file does not have: the file is put aside. By the next decision it could vote
        // again, and still signs nothing in one named so.
        me.caught_up(0);
        assert_eq!(me.hears(&vote(0, (later.0 + 9, [9; 64]), Said::First(None, None)), here, start), Heard::Kept);
        assert!(me.unsure(), "it is as one with no file");
        for (number, silent) in [(later.0 + 2, true), (later.0 + 3, false)] {
            me.decide((number, [5; 64]), LATER + 3 + me.lost.elapsed().as_secs(), 1, list.clone());
            if silent {
                me.abstains();
            }
            assert_eq!(waits(me).is_empty(), silent, "after {number}");
        }
    }

    /// Its folder was put back from an old copy: what it signed since is in no file of its own. With a peer that has some
    /// of it, it learns so while it listens, and is as one with no file. With none it votes again: the limit that
    /// `docs/running.md` names.
    #[test]
    fn a_relay_with_an_old_copy_of_its_file_listens_for_a_round_before_it_votes() {
        let relays = relays();
        let (list, now) = (listed(&relays), Instant::now());
        let (mut nodes, heres) = nodes("old", &relays);
        nodes[0].tick(&heres[0], now);
        let vote = |out| if let Out::Say(vote) = out { vote } else { panic!("{out:?}") };
        let passed: Vec<Vote> = nodes[0].out().into_iter().map(vote).collect();
        assert_eq!(passed.len(), 2, "its proposal and its first vote");
        for vote in &passed {
            assert_eq!(nodes[1].hears(vote, &heres[1], now), Heard::New);
        }
        assert_eq!(nodes[1].of(&list[0].0).as_ref(), passed.last());
        // The latest goes back, in whatever order they came; one of a decision after the peer's, too.
        let signed = |after: (u64, Id), round: u32, said: Said| {
            let message = Message { round, said };
            let signature = Box::new(relays[0].vote(&coinbase::wrong::voted(&after, message), [7; 32]));
            Vote { relay: list[0].0, after, message, signature }
        };
        let later = signed((AFTER.0 + 1, [4; 64]), 0, Said::First(None, None));
        let steps = [
            (signed(AFTER, 1, Said::Second(None)), Heard::New, true),
            (signed(AFTER, 1, Said::First(None, None)), Heard::New, false),
            (signed(AFTER, 0, Said::Second(None)), Heard::New, false),
            (later.clone(), Heard::Kept, true),
        ];
        for (vote, heard, latest) in steps {
            assert_eq!(nodes[1].hears(&vote, &heres[1], now), heard);
            assert_eq!(nodes[1].of(&list[0].0).as_ref() == Some(&vote), latest);
        }
        let (dir, here, round) = (place("old-0"), &heres[0], PROPOSAL + 2 * VOTE);
        for passed in [&passed[..], &passed[1..], &[later], &[]] {
            never(&dir, &ZERO).unwrap();
            let mut node = opened(&dir, Some(list[0].0), false, 0);
            node.caught_up(0);
            node.decide(AFTER, 1, 1, list.clone());
            node.tick(here, now);
            assert_eq!(node.out(), [], "it listens");
            let within = now + round / 2;
            for vote in passed {
                assert_eq!(node.hears(vote, here, within), if vote.after == AFTER { Heard::New } else { Heard::Kept });
            }
            node.tick(here, within);
            assert_eq!(node.out(), []);
            node.tick(here, now + round);
            node.tick(here, now + 10 * LONGEST);
            let said = node.out().iter().filter(|out| matches!(out, Out::Say(_))).count();
            assert_eq!((said, node.unsure()), if passed.is_empty() { (2, false) } else { (0, true) });
            if !passed.is_empty() {
                assert!(!dir.join("votes").exists() && dir.join("votes.old").exists());
                // It votes again in a decision named by a block made since, and does not wait.
                node.decide((8, BLOCK), LATER + 3 + node.lost.elapsed().as_secs(), 1, list.clone());
                node.tick(here, now);
                assert_eq!(node.out().len(), 2);
            }
        }
    }

    /// A relay that starts before its chain has caught up with its file is sent what the file has: it keeps the file, and
    /// votes on as its chain gets there. A vote of that decision that the file has not shows it to be old all the same.
    #[test]
    fn a_relay_whose_chain_is_behind_its_file_keeps_it_when_a_peer_sends_its_own_vote() {
        let relays = relays();
        let (list, dir, now) = (listed(&relays), dir("behind"), Instant::now());
        let here = Here { relays: &relays, me: Some(0), blocks: vec![BLOCK], proposal: Some(BLOCK), punished: 0 };
        let mut node = opened(&dir, Some(list[0].0), true, 0);
        node.old = false;
        node.decide(AFTER, 1, 1, list.clone());
        node.tick(&here, now);
        let own = |out| if let Out::Say(vote) = out { vote } else { panic!("{out:?}") };
        let first: Vec<Vote> = node.out().into_iter().map(own).collect();
        assert_eq!(first.len(), 2, "its proposal and its first vote");
        for passed in &first {
            let mut node = opened(&dir, Some(list[0].0), false, 0);
            node.decide((AFTER.0 - 1, [1; 64]), 1, 1, list.clone());
            assert_eq!(node.hears(passed, &here, now), Heard::Kept);
            assert!(!node.unsure() && dir.join("votes").exists(), "its file has this vote");
            for vote in node.decide(AFTER, 1, 1, list.clone()) {
                assert_eq!(node.hears(&vote, &here, now), Heard::Dropped);
            }
            node.tick(&here, now);
            assert_eq!(node.out().into_iter().map(own).collect::<Vec<_>>(), first, "it goes on in it");
        }
        let message = Message { round: 0, said: Said::Second(None) };
        let signature = Box::new(relays[0].vote(&coinbase::wrong::voted(&AFTER, message), [7; 32]));
        let mut node = opened(&dir, Some(list[0].0), false, 0);
        node.decide((AFTER.0 - 1, [1; 64]), 1, 1, list.clone());
        let vote = Vote { relay: list[0].0, after: AFTER, message, signature };
        assert_eq!(node.hears(&vote, &here, now), Heard::Kept);
        assert!(node.unsure() && !dir.join("votes").exists());
    }

    /// A vote of the relay at place `relay` in the decision of these tests.
    fn vote(relays: &[keys::Identity], relay: usize, round: u32, said: Said) -> Vote {
        let message = Message { round, said };
        let signature = Box::new(relays[relay].vote(&coinbase::wrong::voted(&AFTER, message), [7; 32]));
        Vote { relay: keys::node_name(relays[relay].key()), after: AFTER, message, signature }
    }

    /// What the relay said since it was last asked.
    fn words(node: &mut Voting) -> Vec<Message> {
        let said = |out| if let Out::Say(vote) = out { Some(vote.message) } else { None };
        node.out().into_iter().filter_map(said).collect()
    }

    /// A relay signs two first votes for this one and a third for the others, who may be bound by it: without it here,
    /// nobody could agree again once that relay is silent.
    #[test]
    fn a_third_vote_of_a_relay_is_taken_where_it_makes_two_thirds() {
        let (relays, now) = (relays(), Instant::now());
        let (mut nodes, mut heres) = nodes("third", &relays);
        let (node, here) = (&mut nodes[2], &mut heres[2]);
        here.blocks.clear();
        let first = |relay, block| vote(&relays, relay, 0, Said::First(Some(block), None));
        assert_eq!(node.hears(&first(3, [10; 64]), here, now), Heard::New);
        assert_eq!(node.hears(&first(3, [11; 64]), here, now), Heard::New);
        assert_eq!(node.hears(&first(3, BLOCK), here, now), Heard::Dropped, "it counts for nothing yet");
        node.hears(&vote(&relays, 0, 0, Said::Proposal(BLOCK, None)), here, now);
        node.hears(&first(0, BLOCK), here, now);
        node.hears(&first(1, BLOCK), here, now);
        node.tick(here, now + PROPOSAL);
        assert_eq!(words(node), [Message { round: 0, said: Said::First(None, None) }]);
        assert_eq!(node.hears(&first(3, [12; 64]), here, now), Heard::Dropped);
        assert_eq!(node.hears(&first(3, BLOCK), here, now), Heard::New);
        assert_eq!(node.hears(&first(3, BLOCK), here, now), Heard::Dropped, "once");
        here.blocks.push(BLOCK);
        node.tick(here, now + PROPOSAL);
        assert_eq!(words(node), [Message { round: 0, said: Said::Second(Some(BLOCK)) }]);
    }

    /// A vote passed over as it came is sent once more by whoever rests on it, as each round after the first begins.
    #[test]
    fn a_node_hands_on_what_it_rests_on_as_a_round_begins() {
        let (relays, now) = (relays(), Instant::now());
        let (mut nodes, heres) = nodes("handed", &relays);
        let seconds = [0, 1, 3].map(|relay| vote(&relays, relay, 0, Said::Second(None)));
        for at in [2, 4] {
            let (node, here) = (&mut nodes[at], &heres[at]);
            for vote in &seconds {
                assert_eq!(node.hears(vote, here, now), Heard::New);
            }
            node.tick(here, now);
            let again = |node: &mut Voting| node.out().into_iter().filter(|out| matches!(out, Out::Again(_))).count();
            assert_eq!(again(node), 0, "the first round");
            for relay in [0, 1] {
                node.hears(&vote(&relays, relay, 1, Said::Second(None)), here, now);
            }
            node.tick(here, now);
            let own = usize::from(at == 2) * node.taken.iter().filter(|vote| Some(vote.relay) == node.me).count();
            assert_eq!(again(node), 3 + own);
            node.tick(here, now);
            assert_eq!(again(node), 0, "once a round");
        }
    }

    /// Several things may come between two turns of the clock: a vote is written with what it rested on, not with what
    /// was heard or ended after it.
    #[test]
    fn a_vote_is_written_with_what_it_rests_on_and_nothing_later() {
        let (relays, now) = (relays(), Instant::now());
        let (mut nodes, mut heres) = nodes("later", &relays);
        let (node, here) = (&mut nodes[2], &mut heres[2]);
        here.blocks.clear();
        node.hears(&vote(&relays, 0, 0, Said::Proposal(BLOCK, None)), here, now);
        for relay in [0, 1, 3] {
            node.hears(&vote(&relays, relay, 0, Said::Second(None)), here, now);
        }
        here.blocks.push(BLOCK);
        // The proposal's block is here, and the wait that ends the round is over.
        node.tick(here, now + VOTE);
        let first = Message { round: 0, said: Said::First(Some(BLOCK), None) };
        assert_eq!(words(node), [first]);
        assert_eq!(node.decision.as_ref().map(Decision::round), Some(1));
        let written: Vec<Message> = node.signed.iter().flat_map(|(_, votes)| votes).map(|vote| vote.message).collect();
        assert_eq!(written, [first]);
    }

    /// The relay whose turn it is may have no block to propose while others have: it votes for none in time, as they do.
    #[test]
    fn a_proposer_with_no_block_votes_for_none_once_its_wait_is_over() {
        let (relays, now) = (relays(), Instant::now());
        let (mut nodes, mut heres) = nodes("blockless", &relays);
        let (node, here) = (&mut nodes[0], &mut heres[0]);
        here.proposal = None;
        // Reason enough to begin, and with its own no two thirds of one kind, which would have its second vote follow.
        for (relay, said) in [(1, Said::First(None, None)), (2, Said::Second(None))] {
            node.hears(&vote(&relays, relay, 0, said), here, now);
        }
        node.tick(here, now);
        assert_eq!(words(node), []);
        node.tick(here, now + PROPOSAL);
        assert_eq!(words(node), [Message { round: 0, said: Said::First(None, None) }]);
        // A block that comes after that is for a later round.
        here.proposal = Some(BLOCK);
        node.tick(here, now + PROPOSAL);
        assert_eq!(words(node), []);
    }

    /// One relay can sign at any time. Its vote alone does not have the rounds run while no block is due, which would count
    /// as time the relays lost.
    #[test]
    fn a_decision_begins_only_with_a_reason() {
        let (relays, now) = (relays(), Instant::now());
        let (mut nodes, mut heres) = nodes("reason", &relays);
        let late = now + 100 * LONGEST;
        let mut begun = |at: usize, votes: &[Vote], blocks: &[Id], proposal: Option<Id>| {
            let (node, here) = (&mut nodes[at], &mut heres[at]);
            (here.blocks, here.proposal) = (blocks.to_vec(), proposal);
            node.decide(AFTER, 1, 1, listed(&relays));
            for vote in votes {
                assert_eq!(node.hears(vote, here, now), Heard::New);
            }
            node.tick(here, now);
            node.tick(here, late);
            assert_eq!(votes.iter().filter(|vote| !node.taken.contains(vote)).count(), 0, "all are kept");
            node.decision.is_some()
        };
        let other = [10; 64];
        let of = |relay, round, said| vote(&relays, relay, round, said);
        // A relay that signs nothing, so that no file of its own has it go on.
        for at in [4, 2] {
            assert!(!begun(at, &[], &[BLOCK], None));
            let alone = [(0, None), (0, Some(other)), (1, None)];
            let mut alone: Vec<Vote> = alone.map(|(round, block)| of(3, round, Said::First(block, None))).into();
            alone.extend([0, 1, 2, 7].map(|round| of(3, round, Said::Proposal(BLOCK, None))));
            assert!(!begun(at, &alone, &[BLOCK], None), "one relay, with no turn in the first two rounds");
            assert!(!begun(at, &[of(0, 0, Said::Proposal(other, None))], &[BLOCK], None), "its block is not here");
            assert!(!begun(at, &[of(0, 4, Said::Proposal(BLOCK, None))], &[BLOCK], None), "a round far on");
        }
        for (at, votes, proposal) in [
            (4, vec![], Some(BLOCK)),
            (4, vec![of(0, 0, Said::Proposal(BLOCK, None))], None),
            (4, vec![of(1, 1, Said::Proposal(BLOCK, None))], None),
            (4, vec![of(3, 0, Said::First(None, None)), of(1, 1, Said::Second(None))], None),
            (2, vec![of(0, 0, Said::Proposal(BLOCK, None))], None),
        ] {
            assert!(begun(at, &votes, &[BLOCK], proposal), "{at}: {votes:?}");
        }
        // The last of them signed: started again it goes on, with nothing new to hear.
        assert!(begun(2, &[], &[BLOCK], None));
    }

    /// A stop as one of the two files is written leaves the other, which says what left before. With one of them gone a
    /// relay cannot know which was the later.
    #[test]
    fn of_a_relays_two_files_the_later_whole_one_counts() {
        let (relays, now) = (relays(), Instant::now());
        let (dir, me) = (dir("two"), listed(&relays)[0].0);
        let here = Here { relays: &relays, me: Some(0), blocks: vec![BLOCK], proposal: Some(BLOCK), punished: 0 };
        let mut node = opened(&dir, Some(me), true, 0);
        node.old = false;
        node.decide(AFTER, 1, 1, listed(&relays));
        node.tick(&here, now);
        assert_eq!(words(&mut node).len(), 2, "its proposal and its first vote");
        let files = both_files(&dir.join("votes"));
        let signed = || Voting::open(&dir, ZERO, 0).signed.map(|(after, votes)| (after, votes.len()));
        let count = |file: &PathBuf| counted(&std::fs::read(file).unwrap()).map(|(count, _)| count);
        assert_eq!((files.each_ref().map(count), signed()), ([Some(3), Some(4)], Some((AFTER, 2))));
        let whole = std::fs::read(&files[1]).unwrap();
        for torn in [&whole[..whole.len() / 2], &[&whole[..200], &[0; 9_000]].concat(), &[]] {
            std::fs::write(&files[1], torn).unwrap();
            assert_eq!(signed(), Some((AFTER, 1)));
        }
        write(&files[0], &ZERO, &(AFTER, vec![]), None).unwrap();
        assert_eq!(
            (files.each_ref().map(count), signed()),
            ([Some(3), Some(4)], Some((AFTER, 0))),
            "over the torn one"
        );
        for gone in &files {
            let bytes = std::fs::read(gone).unwrap();
            std::fs::remove_file(gone).unwrap();
            assert_eq!(signed(), None);
            std::fs::write(gone, bytes).unwrap();
        }
        files.iter().try_for_each(|file| std::fs::write(file, [])).unwrap();
        assert_eq!(signed(), None);
    }

    /// Its own votes are in a relay's file without their signatures and are signed again in the same words; another's
    /// has its own, for nobody else may have it to show. A file from before has all. With no signature to be had, or as
    /// another relay, it is as one that cannot know what it signed.
    #[test]
    fn a_relays_own_votes_are_kept_as_words_and_signed_again() {
        let (relays, dir) = (relays(), dir("words"));
        let names = listed(&relays);
        let vote = |at: usize| {
            let message = Message { round: 0, said: Said::First(Some(BLOCK), None) };
            let signature = Box::new(relays[at].vote(&coinbase::wrong::voted(&AFTER, message), [7; 32]));
            Vote { relay: names[at].0, after: AFTER, message, signature }
        };
        let (me, signed) = (names[0].0, (AFTER, vec![vote(1), vote(0)]));
        never(&dir, &ZERO).unwrap();
        for own in [None, Some(me)] {
            write(&dir.join("votes"), &ZERO, &signed, own).unwrap();
            let mut node = Voting::open(&dir, ZERO, 0);
            let kept: Vec<bool> = node.signed.iter().flat_map(|(_, votes)| votes.iter().map(bare)).collect();
            assert_eq!(kept, [false, own.is_some()]);
            assert!(node.relays(me, by(me)) && node.signed.as_ref() == Some(&signed));
        }
        for (name, sign) in [(me, false), (names[1].0, true)] {
            let mut node = Voting::open(&dir, ZERO, 0);
            assert!(!node.relays(name, |vote| by(name)(vote).filter(|_| sign)) && node.unsure());
        }
        let len = |file: &PathBuf| std::fs::metadata(file).unwrap().len();
        let [one, other] = both_files(&dir.join("votes")).each_ref().map(len);
        assert_eq!(one.abs_diff(other), T_SIGNATURE as u64);
    }

    /// Files that are there and cannot be read for a moment, both or the later alone, are not taken for none: the count
    /// would begin again, or the later be written over, and with one of the two written the earlier could count. Not as
    /// root on Unix, who reads whatever the mode says.
    #[test]
    fn a_vote_is_not_written_over_files_that_cannot_be_read() {
        let dir = dir("unread");
        let file = dir.join("votes");
        never(&dir, &ZERO).unwrap();
        write(&file, &ZERO, &(AFTER, vec![]), None).unwrap();
        let files = both_files(&file);
        let read = || files.each_ref().map(|file| std::fs::read(file).unwrap());
        let before = read();
        assert_eq!(before.each_ref().map(|bytes| counted(bytes).unwrap().0), [3, 2]);
        for unread in [&files[..], &files[..1]] {
            #[cfg(windows)]
            let held = unread.iter().map(|file| {
                use std::os::windows::fs::OpenOptionsExt;
                File::options().write(true).share_mode(2).open(file).unwrap() // others may write, not read
            });
            #[cfg(windows)]
            let held: Vec<File> = held.collect();
            #[cfg(unix)]
            let mode = |mode| {
                use std::os::unix::fs::PermissionsExt;
                let mode = std::fs::Permissions::from_mode(mode);
                for file in unread {
                    std::fs::set_permissions(file, mode.clone()).unwrap();
                }
            };
            #[cfg(unix)]
            mode(0o200);
            assert!(write(&file, &ZERO, &((8, [8; 64]), vec![]), None).is_err());
            #[cfg(windows)]
            drop(held);
            #[cfg(unix)]
            mode(0o600);
            assert_eq!(read(), before);
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// Red if a file of proofs, or one written anew, counts as kept with its folder not synced: one that may be written
    /// and not read cannot be. Root reads all, and is refused.
    #[cfg(unix)]
    #[test]
    fn a_file_is_kept_only_once_its_folder_is_synced() {
        let mode = |dir: &Path, mode| {
            std::fs::set_permissions(dir, std::os::unix::fs::PermissionsExt::from_mode(mode)).unwrap();
        };
        let dir = dir("synced");
        let (file, finals) = (dir.join("file"), dir.join(FINALS));
        let proof = Final { after: AFTER, block: [6; 64], round: 0, votes: vec![] };
        std::fs::create_dir(&finals).unwrap();
        // The folder of the proofs, and then the one that lies in.
        for shut in [&finals, &dir] {
            mode(shut, 0o300);
            assert!(File::open(shut).is_err(), "as root this shows nothing: run it as another user");
            assert!(adds(&finals, &ZERO, None, &[&proof]).is_err());
            if *shut == dir {
                assert!(whole(&file, &ZERO, std::iter::empty()).is_err());
            }
            mode(shut, 0o700);
        }
        whole(&file, &ZERO, std::iter::empty()).unwrap();
        adds(&finals, &ZERO, None, &[&proof]).unwrap();
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// The one file that came with a key before there were two is taken for what it says, that the relay never signed, be
    /// it of an earlier chain, and for nothing if it says more or has beside it what a later program makes.
    #[test]
    fn a_file_from_before_there_were_two_is_renewed_only_if_it_says_never() {
        let dir = dir("one");
        let files = both_files(&dir.join("votes"));
        let old = [&ZERO[..], &[0; 72]].concat();
        let signed = |zero| Voting::open(&dir, zero, 0).signed.map(|(after, votes)| (after, votes.len()));
        let other = [&[1; 64][..], &[0; 72]].concat();
        let voted = [&ZERO[..], &7_u64.to_le_bytes(), &[9; 64]].concat();
        for bytes in [&old[..135], &[&old[..], &[0]].concat(), &voted] {
            std::fs::write(&files[0], bytes).unwrap();
            assert!(signed(ZERO).is_none() && !files[1].exists() && std::fs::read(&files[0]).unwrap() == bytes);
        }
        std::fs::write(&files[0], &old).unwrap();
        for beside in ["votes2", "votes.old", "votes2.old", FINALS] {
            std::fs::write(dir.join(beside), []).unwrap();
            assert_eq!(signed(ZERO), None, "{beside} is there");
            std::fs::remove_file(dir.join(beside)).unwrap();
        }
        for bytes in [old, other] {
            for file in &files {
                let _ = std::fs::remove_file(file);
            }
            std::fs::write(&files[0], bytes).unwrap();
            assert_eq!(signed(ZERO), Some((NEVER.0, 0)));
            assert!(files.iter().all(|file| counted(&std::fs::read(file).unwrap()).is_some()), "both are the new ones");
            assert!(!renews(&dir, &ZERO).unwrap());
        }
    }

    /// The proposal and the votes that come while a relay listens count once it votes.
    #[test]
    fn a_relay_that_listened_goes_on_with_what_it_heard() {
        let relays = relays();
        let (list, now) = (listed(&relays), Instant::now());
        let (mut nodes, heres) = nodes("listened", &relays);
        let me = &mut nodes[1];
        me.old = true;
        me.decide(AFTER, 1, 1, list.clone());
        for said in [Said::Proposal(BLOCK, None), Said::First(Some(BLOCK), None)] {
            for relay in if matches!(said, Said::Proposal(..)) { vec![0] } else { vec![0, 2] } {
                let message = Message { round: 0, said };
                let signature = Box::new(relays[relay].vote(&coinbase::wrong::voted(&AFTER, message), [7; 32]));
                me.hears(&Vote { relay: list[relay].0, after: AFTER, message, signature }, &heres[1], now);
            }
        }
        me.tick(&heres[1], now);
        assert_eq!(me.out(), []);
        me.tick(&heres[1], now + PROPOSAL + 2 * VOTE);
        let said: Vec<Said> = (me.out().iter())
            .filter_map(|out| if let Out::Say(vote) = out { Some(vote.message.said) } else { None })
            .collect();
        assert_eq!(said, [Said::First(Some(BLOCK), None), Said::Second(Some(BLOCK))]);
    }

    #[test]
    fn a_relay_signs_in_no_decision_it_may_have_signed_in_before() {
        let relays = relays();
        let (list, dir, now) = (listed(&relays), dir("file"), Instant::now());
        let here = Here { relays: &relays, me: Some(0), blocks: vec![BLOCK], proposal: Some(BLOCK), punished: 0 };
        // What it says in a decision's first moment, or once it has listened for a round: with the first turn, its
        // proposal and its first vote.
        let says = |node: &mut Voting, after: (u64, Id), time: u64, clock: u64| {
            node.decide(after, time, clock, list.clone());
            node.tick(&here, now);
            node.tick(&here, now + PROPOSAL + 2 * VOTE);
            let said = |out| if let Out::Say(vote) = out { Some(vote) } else { None };
            node.out().into_iter().filter_map(said).collect::<Vec<_>>()
        };
        let open = |new: bool| opened(&dir, Some(list[0].0), new, 1_000);
        let first = says(&mut open(true), AFTER, 1, 1_000);
        assert_eq!(first.len(), 2, "a relay that never voted votes in the first it hears of");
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
        assert!(node.relays(list[0].0, by(list[0].0)));
        assert_eq!(says(&mut node, AFTER, 1, 1_000).len(), 2);
        // With no file, or one that cannot be read, it may have signed in any decision named by a block made before its
        // start. A block's time runs ahead of no clock by more than the limit.
        let made = 1_000 + LATER;
        for lost in [None, Some(vec![0; 137])] {
            let files = both_files(&dir.join("votes"));
            match &lost {
                None => std::fs::remove_file(&files[0]).unwrap(),
                Some(bytes) => files.iter().try_for_each(|file| std::fs::write(file, bytes)).unwrap(),
            }
            let mut node = Voting::open(&dir, ZERO, 1_000);
            assert!(!node.relays(list[0].0, by(list[0].0)) && node.unsure());
            assert_eq!(says(&mut node, (9, [3; 64]), made + 1, 1_000), [], "its chain has not caught up");
            node.caught_up(0);
            let passed = LATER + 9;
            node.lost = now.checked_sub(Duration::from_secs(passed)).unwrap();
            assert_eq!(says(&mut node, (10, [4; 64]), made, 1_000 + passed), []);
            let mut set = Voting::open(&dir, ZERO, 1_000);
            set.relays(list[0].0, by(list[0].0));
            set.caught_up(0);
            assert_eq!(says(&mut set, (11, [5; 64]), made + 1, 90_000), [], "the clock was behind at the start");
            // A clock that is behind, and block 11 coming alone after some peer showed one on it: it is not new. The
            // same if both came at once; with nothing shown on it, it is.
            let slow = |shown: u64, alone: bool| {
                let mut slow = Voting::open(&dir, ZERO, 0);
                slow.relays(list[0].0, by(list[0].0));
                slow.caught_up(0);
                (slow.lost, slow.since) = (now, made);
                slow.shows(shown);
                slow.moved(11, alone, 1_060);
                slow.since
            };
            assert_eq!([slow(12, true), slow(11, false), slow(11, true)], [made + 60, made + 60, made]);
            // The store lost too, and blocks dated by a clock that ran ahead before.
            let mut ahead = Voting::open(&dir, ZERO, 0);
            ahead.relays(list[0].0, by(list[0].0));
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
