//! One decision by votes: the block that more than two thirds of the voters' coins make final. Tendermint's rules
//! (arXiv 1807.04938, algorithm 1, whose lines are named beside each rule).
//!
//! The rules alone, with no network, no clock and no signatures. Whoever runs them hands in what a voter signed
//! ([`Decision::heard`]) and each wait that ended ([`Decision::waited`]), and does what they answer ([`Act`]).
//!
//! Tendermint needs a value that is good for everyone alike. Whether a voter has checked a block, has it on its best
//! chain, or finds its time near its clock is not: it changes with what the voter has seen. So a [`Judge`] is asked only
//! of a proposal that brings no earlier two thirds. Asked of one that brings them, it can stop the votes for good: some
//! are bound to a block the rest no longer take, neither side has two thirds, and every voter is honest. Nor need it be
//! asked: of more than two thirds one at least is honest and was asked, so the block follows the rules.

use std::collections::{BTreeMap, BTreeSet};
use std::mem::{discriminant, take};

/// What is voted on: a block's ID.
pub type Id = [u8; 64];

/// What a voter knows of a block.
pub trait Judge {
    /// Whether this voter would have it now: it has checked that the block follows the rules and stands on the last final
    /// block, it is what its best chain and its clock say, and it was made for this `round`, if it names one. It is
    /// asked only of a block proposed on no earlier round's two thirds.
    fn fresh(&self, block: &Id, round: u32) -> bool;
}

/// Where a voter is in a round: what it has yet to do.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub enum Step {
    /// Its first vote, once the proposal is there.
    First,
    /// Its second vote, once two thirds of the first votes are there.
    Second,
    /// Nothing: it waits for two thirds of the second votes.
    Done,
}

/// What a voter signs and sends to all.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct Message {
    /// The round it is said in.
    pub round: u32,
    /// What is said.
    pub said: Said,
}

impl Message {
    /// Whether no honest voter says both, so that the two signed are the proof of a wrong with nothing else to read:
    /// two that differ of a kind in a round, or a second vote for one block and later a first vote for another that
    /// names no round since.
    #[must_use]
    pub fn against(self, other: Self) -> bool {
        let bound = |one: Self, later: Self| match (one.said, later.said) {
            (Said::Second(Some(bound)), Said::First(Some(block), rests)) => {
                one.round < later.round && bound != block && rests < Some(one.round)
            }
            _ => false,
        };
        let twice = self.round == other.round && self.said != other.said && self.said.like(other.said);
        twice || bound(self, other) || bound(other, self)
    }

    /// Its bytes, one form for each message: the round, little-endian; the kind, a byte; the block, and the round it
    /// rests on, each after a byte that says whether there is one.
    #[must_use]
    pub fn encode(self) -> Vec<u8> {
        let (kind, block, rests) = match self.said {
            Said::Proposal(block, rests) => (0, Some(block), rests),
            Said::First(block, rests) => (1, block, rests),
            Said::Second(block) => (2, block, None),
        };
        let mut b = [&self.round.to_le_bytes()[..], &[kind, u8::from(block.is_some())]].concat();
        b.extend(block.iter().flatten());
        b.push(u8::from(rests.is_some()));
        b.extend(rests.iter().flat_map(|round| round.to_le_bytes()));
        b
    }

    /// The message from the front of `b`, or `None` if it is none: a first vote for no block rests on no round.
    #[must_use]
    pub fn decode(b: &mut &[u8]) -> Option<Self> {
        let (round, [kind]) = (u32::from_le_bytes(part(b)?), part(b)?);
        let block = if there(b)? { Some(part(b)?) } else { None };
        let rests = if there(b)? { Some(u32::from_le_bytes(part(b)?)) } else { None };
        let said = match (kind, block, rests) {
            (0, Some(block), rests) => Said::Proposal(block, rests),
            (1, Some(_), _) | (1, None, None) => Said::First(block, rests),
            (2, block, None) => Said::Second(block),
            _ => return None,
        };
        Some(Self { round, said })
    }
}

/// The first bytes of `b`, taken off it.
fn part<const N: usize>(b: &mut &[u8]) -> Option<[u8; N]> {
    let (part, rest) = b.split_first_chunk()?;
    *b = rest;
    Some(*part)
}

/// Whether a byte says that something follows it.
fn there(b: &mut &[u8]) -> Option<bool> {
    match part(b)? {
        [0] => Some(false),
        [1] => Some(true),
        _ => None,
    }
}

/// What a voter says in a round.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub enum Said {
    /// The block proposed, and the earlier round in which it had two thirds of the first votes, if it had.
    Proposal(Id, Option<u32>),
    /// The first vote: for the block proposed, or for none. It names the earlier round the proposal rests on, so that
    /// one who gave its second vote to a block, and then a first vote to another without cause, is shown by the two. It
    /// counts only where that round's two thirds for its block are known.
    First(Option<Id>, Option<u32>),
    /// The second vote: for the block that had two thirds of the first votes, or for none.
    Second(Option<Id>),
}

impl Said {
    /// The block it is for, if it is for one.
    #[must_use]
    pub fn block(self) -> Option<Id> {
        match self {
            Self::Proposal(block, _) => Some(block),
            Self::First(block, _) | Self::Second(block) => block,
        }
    }

    /// Whether both are proposals, first votes or second votes.
    fn like(self, other: Self) -> bool {
        discriminant(&self) == discriminant(&other)
    }
}

/// What the voter is to do.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Act {
    /// Sign this and send it to all.
    Say(Message),
    /// Make a block and hand it to [`Decision::propose`].
    Propose,
    /// Wait, longer in each round, then call [`Decision::waited`] with the same two.
    Wait(u32, Step),
    /// This block is final, and the decision over. It may be one not seen yet: to be fetched, and checked as any block.
    Final(Id),
}

/// What was said in a round, with each voter's place on the list; of two proposals the first heard counts.
///
/// A voter who signed two votes counts for both blocks: were the first heard to count alone, voters told different
/// things would never agree that a block had two thirds, and whoever is bound to it would stay bound alone. Two thirds
/// for each of two blocks still take more than a third who sign twice.
#[derive(Clone, Default, PartialEq, Eq, Hash)]
struct Round {
    proposal: Option<(Id, Option<u32>)>,
    votes: BTreeSet<(usize, Said)>,
}

/// One voter's part in one decision.
///
/// What it keeps grows with the voters and the rounds gone by, not with what one of them signs: of each voter two votes
/// of a kind in a round, which prove that it signed twice, and more only as part of two thirds for a block. Of rounds
/// beyond the next it keeps who is there; what they said is to be sent again once this voter is there too.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct Decision {
    /// The coins behind each voter.
    coins: Vec<u64>,
    me: usize,
    round: u32,
    step: Step,
    /// The last block this voter gave its second vote, and the round.
    bound: Option<(u32, Id)>,
    /// The last block it saw two thirds of the first votes for, and the round: what it proposes when its turn comes.
    backed: Option<(u32, Id)>,
    rounds: BTreeMap<u32, Round>,
    /// The latest round each voter was heard in.
    latest: Vec<u32>,
    /// The waits begun in this round.
    waits: BTreeSet<Step>,
    decided: Option<Id>,
    acts: Vec<Act>,
}

/// Who proposes in a round, of so many voters: each in turn (provisional; by their coins once those differ).
#[must_use]
pub fn turn(round: u32, voters: usize) -> usize {
    round as usize % voters
}

impl Decision {
    /// The decision among voters with these `coins`, as the voter at place `me`, and what to do first. A voter that
    /// stopped in it hands in the votes it [rested on](Self::rests) as it last signed, and all its own. It goes on where
    /// it last signed, with what it had not yet signed there, bound to the block of its last second vote: what it signs
    /// from then on is against nothing it signed before. Were it to go on in the next round, the rest could wait for
    /// ever for the vote it left out.
    #[must_use]
    pub fn new(coins: Vec<u64>, me: usize, before: &[(usize, Message)]) -> (Self, Vec<Act>) {
        let mut new = Self {
            latest: vec![0; coins.len()],
            coins,
            me,
            round: 0,
            step: Step::First,
            bound: None,
            backed: None,
            rounds: BTreeMap::new(),
            waits: BTreeSet::new(),
            decided: None,
            acts: Vec::new(),
        };
        for &(from, message) in before.iter().filter(|(_, message)| !matches!(message.said, Said::Proposal(..))) {
            new.round = new.round.max(message.round);
            new.add(from, message, true);
        }
        let own = || before.iter().filter(|(from, _)| *from == me).map(|(_, message)| *message);
        let second = |message: Message| match message.said {
            Said::Second(Some(block)) => Some((message.round, block)),
            _ => None,
        };
        new.bound = own().filter_map(second).max();
        let named = before.iter().filter_map(|(_, message)| Some((message.round, message.said.block()?)));
        new.backed = named.filter(|(round, block)| new.backed_in(*round, *block)).max();
        if let Some(Message { round, said }) = own().max() {
            new.round = round;
            new.step = match said {
                Said::Proposal(..) => Step::First,
                Said::First(..) => Step::Second,
                Said::Second(_) => Step::Done,
            };
            let proposed = |message: Message| match message.said {
                Said::Proposal(block, rests) if message.round == round => Some((block, rests)),
                _ => None,
            };
            new.rounds.entry(round).or_default().proposal = own().find_map(proposed);
            if new.step == Step::First {
                new.acts.push(Act::Wait(round, Step::First));
            }
        } else {
            new.begin(0);
        }
        let acts = take(&mut new.acts);
        (new, acts)
    }

    /// The block made for [`Act::Propose`]. Nothing if the round has gone on since.
    pub fn propose(&mut self, block: Id, judge: &impl Judge) -> Vec<Act> {
        if self.proposer(self.round) == self.me && self.step == Step::First && self.now().proposal.is_none() {
            self.say(Said::Proposal(block, None));
        }
        self.settle(judge)
    }

    /// What the voter at place `from` signed, its block known here if it is a proposal.
    pub fn heard(&mut self, from: usize, message: Message, judge: &impl Judge) -> Vec<Act> {
        self.keep(from, message);
        self.settle(judge)
    }

    /// What another voter [rests on](Self::rests): of these, votes that make up two thirds for a block are all kept. A
    /// proposal is passed over: its block may not be here yet, and judged now it would count for nothing later. With
    /// none, what a voter that starts again has yet to do.
    pub fn handed(&mut self, rests: &[(usize, Message)], judge: &impl Judge) -> Vec<Act> {
        for &(from, message) in rests {
            if matches!(message.said, Said::Proposal(..)) {
                continue;
            }
            self.keep(from, message);
            let Message { round, said } = message;
            let same =
                |other: Message| other.round == round && other.said.like(said) && other.said.block() == said.block();
            let voters = rests.iter().filter(|(_, other)| same(*other)).map(|(from, _)| *from);
            if said.block().is_some() && self.over(2, voters) {
                self.add(from, message, true);
            }
        }
        self.settle(judge)
    }

    /// The votes this voter rests on, to be handed on: a dishonest voter who told it alone would hold up the rest. They
    /// are the first votes behind the block it would propose, in each round that gave it two thirds, for a vote may
    /// name one of them; and the second votes that ended its last round and those that made a block final.
    #[must_use]
    pub fn rests(&self) -> Vec<(usize, Message)> {
        let ended = self.round.checked_sub(1);
        let backing = self.backed.map(|(round, block)| (block, self.backing(round, block)));
        let backs = |round, said: Said| {
            backing.as_ref().is_some_and(|(block, rounds)| said.block() == Some(*block) && rounds.contains(&round))
        };
        let handed = |round, said| match said {
            Said::First(..) => backs(round, said),
            Said::Second(block) => ended == Some(round) || block.is_some() && block == self.decided,
            Said::Proposal(..) => false,
        };
        self.votes().filter(|(_, message)| handed(message.round, message.said)).collect()
    }

    /// Every two votes that prove a voter signed twice, to be handed on too.
    pub fn twice(&self) -> impl Iterator<Item = (usize, Message)> {
        self.votes().filter(|&(from, Message { round, said })| {
            let mut votes = self.rounds[&round].votes.iter();
            votes.any(|&(who, other)| who == from && other != said && other.like(said))
        })
    }

    fn votes(&self) -> impl Iterator<Item = (usize, Message)> {
        let votes = self.rounds.iter().flat_map(|(round, heard)| heard.votes.iter().map(move |vote| (*round, vote)));
        votes.map(|(round, &(from, said))| (from, Message { round, said }))
    }

    /// The round this voter is in.
    #[must_use]
    pub fn round(&self) -> u32 {
        self.round
    }

    /// The wait for `step` in `round` is over (lines 57 to 67).
    pub fn waited(&mut self, round: u32, step: Step, judge: &impl Judge) -> Vec<Act> {
        if round == self.round && self.decided.is_none() {
            match step {
                Step::First if self.step == Step::First => self.first(None, None),
                Step::Second if self.step == Step::Second => self.second(None),
                Step::Done => self.begin(round.saturating_add(1)),
                _ => {}
            }
        }
        self.settle(judge)
    }

    /// Applies the rules until none has anything left to do.
    fn settle(&mut self, judge: &impl Judge) -> Vec<Act> {
        while self.decided.is_none() && self.rule(judge) {}
        take(&mut self.acts)
    }

    /// Applies the first rule that has something to do; whether one had.
    fn rule(&mut self, judge: &impl Judge) -> bool {
        let now = self.now();
        // One that stopped after its first vote may name the block already, by what it wrote with it, and still owes it
        // the second.
        let backed = now.proposal.map(|(block, _)| block).filter(|&block| {
            let new = self.step == Step::Second || self.backed != Some((self.round, block));
            self.step != Step::First && new && self.backed_in(self.round, block)
        });
        let vote = now.proposal.filter(|_| self.step == Step::First);
        let vote = vote.and_then(|(block, rests)| Some((block, rests, self.takes(block, rests, judge)?)));
        let firsts = self.two_thirds(now, |said| matches!(said, Said::First(..)));
        let no_firsts = self.two_thirds(now, |said| matches!(said, Said::First(None, _)));
        let seconds = self.two_thirds(now, |said| matches!(said, Said::Second(_)));
        if let Some((block, rests, takes)) = vote {
            // Lines 22 and 28.
            self.first(takes.then_some(block), rests.filter(|_| takes));
        } else if let Some(block) = backed {
            // Line 36, without its question whether the block is good.
            self.backed = Some((self.round, block));
            if self.step == Step::Second {
                self.bound = self.backed;
                self.second(Some(block));
            }
        } else if self.step == Step::Second && no_firsts {
            // Line 44.
            self.second(None);
        } else if self.step == Step::Second && firsts && self.waits.insert(Step::Second) {
            // Line 34.
            self.acts.push(Act::Wait(self.round, Step::Second));
        } else if seconds && self.waits.insert(Step::Done) {
            // Line 47.
            self.acts.push(Act::Wait(self.round, Step::Done));
        } else {
            return false;
        }
        true
    }

    /// Whether the first vote is for `block`, proposed as resting on an earlier round's two thirds or on none; no
    /// answer while those two thirds are not here. It is for none where that vote is [against](Message::against) one this
    /// voter gave: whoever is bound to the block itself may have given another its second vote since the round named.
    fn takes(&self, block: Id, rests: Option<u32>, judge: &impl Judge) -> Option<bool> {
        let vote = Message { round: self.round, said: Said::First(Some(block), rests) };
        let free = || !self.votes().any(|(from, given)| from == self.me && given.against(vote));
        match rests {
            None => Some(judge.fresh(&block, self.round) && free()),
            Some(round) => (round < self.round && self.backed_in(round, block)).then(free),
        }
    }

    /// Line 11: the round begins. Its proposer proposes what had two thirds before, or else a block of its own.
    fn begin(&mut self, round: u32) {
        (self.round, self.step) = (round, Step::First);
        self.waits.clear();
        self.rounds.entry(round).or_default();
        if self.decided.is_some() {
            return;
        }
        match (self.proposer(round) == self.me, self.backed) {
            (true, Some((rests, block))) => self.say(Said::Proposal(block, Some(rests))),
            // It may have no block yet, or never: it waits for its own no longer than the others do.
            (true, None) => self.acts.extend([Act::Propose, Act::Wait(round, Step::First)]),
            (false, _) => self.acts.push(Act::Wait(round, Step::First)),
        }
    }

    fn first(&mut self, block: Option<Id>, rests: Option<u32>) {
        self.step = Step::Second;
        self.say(Said::First(block, rests));
    }

    fn second(&mut self, block: Option<Id>) {
        self.step = Step::Done;
        self.say(Said::Second(block));
    }

    fn say(&mut self, said: Said) {
        let message = Message { round: self.round, said };
        self.acts.push(Act::Say(message));
        self.keep(self.me, message);
    }

    fn keep(&mut self, from: usize, message: Message) {
        let Some(latest) = self.latest.get_mut(from) else { return };
        *latest = message.round.max(*latest);
        self.follow();
        match message.said {
            Said::Proposal(block, rests) => {
                if from == self.proposer(message.round) && message.round <= self.round.saturating_add(1) {
                    self.rounds.entry(message.round).or_default().proposal.get_or_insert((block, rests));
                }
            }
            _ => self.add(from, message, false),
        }
    }

    /// Line 55: goes to the last round that voters with more than a third have reached.
    fn follow(&mut self) {
        let there = |round: u32| self.latest.iter().enumerate().filter(move |(_, latest)| **latest >= round);
        let later = self.latest.iter().copied().filter(|&round| round > self.round);
        let round = later.filter(|&round| self.over(1, there(round).map(|(voter, _)| voter))).max();
        if let Some(round) = round.filter(|_| self.decided.is_none()) {
            self.begin(round);
        }
    }

    /// Adds a vote: of a voter's votes of a kind the first two, and one that counts for a block `backed` by two thirds.
    fn add(&mut self, from: usize, Message { round, said }: Message, backed: bool) {
        if from < self.coins.len() && round <= self.round.saturating_add(1) {
            let counts = |said: Said| match said {
                Said::First(Some(block), Some(rests)) => rests < round && self.backed_in(rests, block),
                _ => true,
            };
            let kept = self.rounds.get(&round).into_iter().flat_map(|heard| &heard.votes);
            let alike = kept.filter(|(who, other)| *who == from && other.like(said)).map(|(_, other)| *other);
            let new = || !alike.clone().any(|other| other.block() == said.block() && counts(other)) && counts(said);
            if alike.clone().count() < 2 || backed && new() {
                self.rounds.entry(round).or_default().votes.insert((from, said));
            }
            // Line 49: the block has two thirds of the second votes of a round. It is final, whether or not its
            // proposal came: a proposer who sent two may have left this voter with the other.
            if let Said::Second(Some(block)) = said
                && self.decided.is_none()
                && self.two_thirds(&self.rounds[&round], |other| other == said)
            {
                self.decided = Some(block);
                self.acts.push(Act::Final(block));
            }
        }
    }

    fn proposer(&self, round: u32) -> usize {
        turn(round, self.coins.len())
    }

    fn now(&self) -> &Round {
        &self.rounds[&self.round]
    }

    /// Whether `block` had two thirds of the first votes of `round`.
    fn backed_in(&self, round: u32, block: Id) -> bool {
        self.backing(round, block).contains(&round)
    }

    /// The rounds up to `round` in which `block` had two thirds of the first votes. A vote that names a round counts
    /// only if that is one of them. Else voters with more than a third could name one that never was, and make two
    /// blocks final with no two votes of theirs [against](Message::against) each other.
    fn backing(&self, round: u32, block: Id) -> BTreeSet<u32> {
        let mut backing = BTreeSet::new();
        for (&at, heard) in self.rounds.range(..=round) {
            let rests = |rests: Option<u32>| rests.is_none_or(|rests| backing.contains(&rests));
            let first = |said| matches!(said, Said::First(Some(voted), named) if voted == block && rests(named));
            if self.two_thirds(heard, first) {
                backing.insert(at);
            }
        }
        backing
    }

    /// Whether voters with more than two thirds of the coins gave a vote that `counts`.
    fn two_thirds(&self, round: &Round, counts: impl Fn(Said) -> bool) -> bool {
        self.over(2, round.votes.iter().filter(|(_, said)| counts(*said)).map(|(from, _)| *from))
    }

    /// Whether these voters have more than so many thirds of the coins.
    fn over(&self, thirds: u128, voters: impl Iterator<Item = usize>) -> bool {
        let voters: BTreeSet<usize> = voters.collect();
        let theirs: u128 = voters.iter().filter_map(|&voter| self.coins.get(voter)).copied().map(u128::from).sum();
        3 * theirs > thirds * self.coins.iter().copied().map(u128::from).sum::<u128>()
    }
}

#[cfg(test)]
mod search;
#[cfg(test)]
mod tests;
