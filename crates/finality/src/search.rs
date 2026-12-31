//! Every order of messages among four voters, one of them dishonest, through the first rounds: no two blocks are ever
//! final, no honest voter says two things that prove it wrong, and from each state reached the honest ones decide once
//! their messages come in time. With two dishonest, two blocks can be final, and then both are shown by two votes of
//! their own.
//!
//! A voter's next move follows from a few messages: a proposal, up to three votes of a kind. So what can happen next is
//! the least sets of messages that make a voter do something, and a wait that ends. Whatever else was on its way can
//! come later. The dishonest may say anything to anyone, and different things to each. An honest voter may stop at any
//! moment and start again with what it wrote down.

use super::*;
use std::collections::{HashMap, HashSet};
use std::hash::{BuildHasher, Hash, RandomState};
use std::slice::from_ref;
use std::thread;

const VOTERS: usize = 4;
/// The parts made of one voter, those left out since among them, and the time at which the search with two dishonest
/// gives up: some gigabytes, and hours.
const MOST: usize = 8_000_000;
const LONGEST: std::time::Duration = std::time::Duration::from_hours(3);
/// A block that breaks the rules.
const BAD: Id = [9; 64];
/// Blocks nobody proposed.
const MADE_UP: [Id; 2] = [[1; 64], [2; 64]];

/// The block an honest voter makes in a round.
fn made(round: u32) -> Id {
    [u8::try_from(round).expect("few rounds") + 10; 64]
}

fn proposer(round: u32) -> usize {
    round as usize % VOTERS
}

/// As fresh as this move has it: in the search a voter may find any block that breaks no rule fresh or not.
struct Sees(bool);

impl Judge for Sees {
    fn fresh(&self, block: &Id, _: u32) -> bool {
        self.0 && *block != BAD
    }
}

/// The parts of the honest voters where one is not, by number.
type State = [u32; VOTERS - 1];

/// What is searched: the places of the dishonest voters, and the rounds in which all can happen.
#[derive(Clone, Copy)]
struct World {
    liars: &'static [usize],
    /// Of two, the one no two votes show.
    unshown: Option<usize>,
    rounds: u32,
    /// How often the honest voters stop and start again, all together; any number of times if none is given.
    stops: Option<u32>,
}

/// After the rounds searched: only what was made since is fresh.
impl Judge for World {
    fn fresh(&self, block: &Id, _: u32) -> bool {
        (self.rounds..).take(4 * VOTERS).any(|round| *block == made(round))
    }
}

/// The same while this block has not come yet.
struct Lacks(World, Id);

impl Judge for Lacks {
    fn fresh(&self, block: &Id, round: u32) -> bool {
        *block != self.1 && self.0.fresh(block, round)
    }
}

/// A voter as bytes: each number and block in one.
type Packed = Box<[u8]>;

fn small(number: impl TryInto<u8>) -> u8 {
    number.try_into().ok().expect("a small number")
}

/// None as 0, and a round as the one after it.
fn after(round: Option<u32>) -> u8 {
    round.map_or(0, |round| small(round + 1))
}

/// None as 0. Each block here is one byte over and over.
fn short(block: Option<Id>) -> u8 {
    block.map_or(0, |block| {
        assert!(block[0] > 0 && block == [block[0]; 64], "not a block of this search");
        block[0]
    })
}

fn word(said: Said) -> Vec<u8> {
    match said {
        Said::Proposal(block, rests) => vec![0, short(Some(block)), after(rests)],
        Said::First(block, rests) => vec![1, short(block), after(rests)],
        Said::Second(block) => vec![2, short(block), 0],
    }
}

/// What is left to read of a voter's bytes.
struct Bytes<'a>(&'a [u8]);

impl Bytes<'_> {
    fn next(&mut self) -> u32 {
        let (first, rest) = self.0.split_first().expect("more bytes");
        self.0 = rest;
        u32::from(*first)
    }

    fn round(&mut self) -> Option<u32> {
        self.next().checked_sub(1)
    }

    fn block(&mut self) -> Option<Id> {
        Some(self.next()).filter(|block| *block > 0).map(|block| [small(block); 64])
    }

    fn said(&mut self) -> Said {
        match (self.next(), self.block(), self.round()) {
            (0, Some(block), rests) => Said::Proposal(block, rests),
            (1, block, rests) => Said::First(block, rests),
            (2, block, None) => Said::Second(block),
            _ => panic!("no word"),
        }
    }
}

/// An honest voter: its part, what it said, the waits it has begun and the block final for it.
#[derive(Clone, PartialEq, Eq, Hash)]
struct Voter {
    part: Decision,
    said: Vec<Message>,
    /// What it rested on as it signed each of the last of those: all it signed in this move.
    kept: Vec<Vec<(usize, Message)>>,
    waits: BTreeSet<(u32, Step)>,
    last: Option<Id>,
    /// All it heard of the dishonest voter that is not to be shown.
    told: BTreeSet<Message>,
    /// Where two are dishonest, all it heard of the other honest one, kept over a stop: its part forgets there what it no
    /// longer rests on, and would fit beside another that never said it.
    heard: BTreeSet<Message>,
    /// How often it stopped, where that is counted.
    stopped: u32,
}

impl Voter {
    fn new(me: usize) -> Self {
        let (part, acts) = Decision::new(vec![1; VOTERS], me, &[]);
        let (said, waits, [told, heard]) = (Vec::new(), BTreeSet::new(), [(); 2].map(|()| BTreeSet::new()));
        let mut voter = Self { part, said, kept: Vec::new(), waits, last: None, told, heard, stopped: 0 };
        voter.act(acts);
        voter.kept.clear();
        voter
    }

    /// Its bytes, all of it: a tenth of a kilobyte where the voter itself takes some, for the search keeps millions.
    /// [`unpack`](Self::unpack) gives the same voter back, checked each time.
    fn pack(&self) -> Packed {
        let Self { part, said, kept, waits, last, told, heard, stopped } = self;
        let Decision { coins, me, round, step, bound, backed, rounds, latest, waits: begun, decided, acts } = part;
        assert!(*coins == [1; VOTERS] && latest.len() == VOTERS && acts.is_empty() && kept.is_empty());
        let mut b = vec![small(*me), small(*round), small(*step as u32), small(*stopped)];
        b.extend(latest.iter().map(|round| small(*round)));
        for seen in [bound, backed] {
            b.extend([after(seen.map(|(round, _)| round)), short(seen.map(|(_, block)| block))]);
        }
        b.extend([short(*decided), short(*last), small(begun.len()), small(waits.len()), small(rounds.len())]);
        b.extend(begun.iter().map(|step| small(*step as u32)));
        b.extend(waits.iter().flat_map(|(round, step)| [small(*round), small(*step as u32)]));
        for (round, Round { proposal, votes }) in rounds {
            let proposed = [short(proposal.map(|(block, _)| block)), after(proposal.and_then(|(_, rests)| rests))];
            b.extend([small(*round), proposed[0], proposed[1], small(votes.len())]);
            b.extend(votes.iter().flat_map(|(from, said)| [vec![small(*from)], word(*said)].concat()));
        }
        for messages in [said.clone(), told.iter().copied().collect(), heard.iter().copied().collect()] {
            b.push(small(messages.len()));
            b.extend(messages.iter().flat_map(|message| [vec![small(message.round)], word(message.said)].concat()));
        }
        assert!(Self::unpack(&b) == *self, "a voter is not its bytes: {}", show(from_ref(self)));
        b.into()
    }

    /// How often the voter of these bytes stopped.
    fn stops(b: &[u8]) -> u32 {
        u32::from(b[3])
    }

    fn unpack(b: &[u8]) -> Self {
        let (mut b, step) = (Bytes(b), |step| [Step::First, Step::Second, Step::Done][step as usize]);
        let (me, round, at, stopped) = (b.next() as usize, b.next(), step(b.next()), b.next());
        let latest = (0..VOTERS).map(|_| b.next()).collect();
        let [bound, backed] = [(); 2].map(|()| {
            let (round, block) = (b.round(), b.block());
            round.zip(block)
        });
        let (decided, last, [begun, waits, rounds]) = (b.block(), b.block(), [(); 3].map(|()| b.next()));
        let begun = (0..begun).map(|_| step(b.next())).collect();
        let waits = (0..waits).map(|_| (b.next(), step(b.next()))).collect();
        let rounds = (0..rounds).map(|_| {
            let (round, block, rests, votes) = (b.next(), b.block(), b.round(), b.next());
            let votes = (0..votes).map(|_| (b.next() as usize, b.said())).collect();
            (round, Round { proposal: block.map(|block| (block, rests)), votes })
        });
        let rounds = rounds.collect();
        let mut messages = || -> Vec<_> {
            let count = b.next();
            (0..count).map(|_| Message { round: b.next(), said: b.said() }).collect()
        };
        let (said, [told, heard]) = (messages(), [(); 2].map(|()| messages().into_iter().collect()));
        assert!(b.0.is_empty(), "bytes left over");
        let (coins, acts) = (vec![1; VOTERS], Vec::new());
        let part = Decision { coins, me, round, step: at, bound, backed, rounds, latest, waits: begun, decided, acts };
        Self { part, said, kept: Vec::new(), waits, last, told, heard, stopped }
    }

    fn act(&mut self, acts: Vec<Act>) {
        for act in acts {
            match act {
                Act::Say(message) => {
                    self.said.push(message);
                    self.kept.push(self.part.rests());
                }
                Act::Wait(round, step) => _ = self.waits.insert((round, step)),
                Act::Final(block) => self.last = Some(block),
                Act::Propose => {
                    let acts = self.part.propose(made(self.part.round), &Sees(true));
                    self.act(acts);
                }
            }
        }
        self.waits.retain(|&(round, _)| round == self.part.round && self.last.is_none());
    }

    fn hears(&mut self, from: usize, message: Message, judge: &impl Judge) {
        let acts = self.part.heard(from, message, judge);
        self.act(acts);
    }

    fn waited(&mut self, wait: (u32, Step), judge: &impl Judge) {
        self.waits.remove(&wait);
        let acts = self.part.waited(wait.0, wait.1, judge);
        self.act(acts);
    }

    /// The voter after it stopped with so many of its messages written down and started again: with those and what it
    /// rested on as it signed the last of them, all that its file has.
    fn again(&self, written: usize) -> Self {
        let mut again = self.clone();
        again.said.truncate(written);
        let rests = self.kept[written + self.kept.len() - self.said.len() - 1].clone();
        let (part, acts) = Decision::new(vec![1; VOTERS], self.part.me, &[rests, again.words()].concat());
        (again.part, again.waits) = (part, BTreeSet::new());
        again.act(acts);
        again
    }

    /// What it said, with its place.
    fn words(&self) -> Vec<(usize, Message)> {
        self.said.iter().map(|&message| (self.part.me, message)).collect()
    }

    /// What tells whether it did something.
    fn did(&self) -> impl PartialEq + use<> {
        let part = &self.part;
        (part.round, part.step, part.bound, self.backs(), self.said.len(), self.waits.clone(), self.last)
    }

    /// Each block with two thirds of a round's first votes, which a later vote may name.
    fn backs(&self) -> BTreeSet<(u32, Id)> {
        let votes =
            self.part.rounds.iter().flat_map(|(&round, heard)| heard.votes.iter().map(move |vote| (round, vote)));
        let firsts = votes.filter(|(_, (_, said))| matches!(said, Said::First(..)));
        let named: BTreeSet<_> = firsts.filter_map(|(round, (_, said))| Some((round, said.block()?))).collect();
        named.into_iter().filter(|&(round, block)| self.part.backed_in(round, block)).collect()
    }

    /// All it has heard and said, and not forgotten.
    fn known(&self) -> BTreeSet<(usize, Message)> {
        let of = |(&round, heard): (&u32, &Round)| {
            let proposal = heard.proposal.map(|(block, rests)| (proposer(round), Said::Proposal(block, rests)));
            let said: Vec<_> = proposal.into_iter().chain(heard.votes.iter().copied()).collect();
            said.into_iter().map(move |(from, said)| (from, Message { round, said }))
        };
        self.part.rounds.iter().flat_map(of).collect()
    }

    /// Forgets what can come again: all but its own words, the proposal of its round, two thirds of the first votes, and
    /// those of the dishonest voters' votes that it rests on; where two are, the other honest one's second vote behind its
    /// final block, which holds it to what that one said. More can happen this way, never less.
    fn forget(&mut self, liars: &[usize]) {
        let backs = self.backs();
        let part = &mut self.part;
        let (me, now, last) = (part.me, part.round, self.last);
        part.waits.clear();
        part.latest = vec![0; VOTERS];
        part.rounds.retain(|&round, heard| {
            if round != now && proposer(round) != me {
                heard.proposal = None;
            }
            // That they voted is all that ends a round, not for what.
            let second = |&&(from, said): &&(usize, Said)| liars.contains(&from) && matches!(said, Said::Second(_));
            let ended = round + 1 == now && heard.votes.iter().any(|vote| second(&vote));
            heard.votes.retain(|&(from, said)| match said {
                _ if from == me => true,
                Said::First(Some(block), _) => backs.contains(&(round, block)),
                Said::Second(Some(block)) => (liars.len() > 1) != liars.contains(&from) && last == Some(block),
                _ => false,
            });
            heard.votes.extend(liars.iter().filter(|_| ended).map(|liar| (*liar, Said::Second(None))));
            round == now || *heard != Round::default()
        });
    }

    /// The same voter where all the honest have voted alike for a block, of `words`, which are theirs: it rests on their
    /// votes then, not on the dishonest one's in place of any. It may hear theirs at any time and that one's again, and
    /// no rule asks for more votes than these. Nothing is put in that was not said.
    fn settled(&self, words: &[(usize, Message)]) -> Self {
        let (backs, mut settled) = (self.backs(), self.clone());
        for (&round, heard) in &mut settled.part.rounds {
            for said in heard.votes.clone().into_iter().map(|(_, said)| said) {
                let alike = |other: Said| other.like(said) && other.block() == said.block();
                let honest = words.iter().filter(|(_, word)| word.round == round && alike(word.said));
                let honest: BTreeSet<_> = honest.map(|&(from, word)| (from, word.said)).collect();
                let first = matches!(said, Said::First(..));
                let rests = said.block().is_some_and(|block| {
                    if first { backs.contains(&(round, block)) } else { self.last == Some(block) }
                });
                if rests && honest.iter().map(|(from, _)| from).collect::<BTreeSet<_>>().len() == VOTERS - 1 {
                    let own = self.part.me;
                    heard.votes.retain(|&(from, other)| from == own || !alike(other));
                    // The second votes of the others are forgotten in any case.
                    heard.votes.extend(honest.into_iter().filter(|_| first));
                }
            }
        }
        // Its lock, the block it may name, its final block and what it waits for are its own, and stay.
        let own = |voter: &Self| (voter.part.bound, voter.part.backed, voter.last, voter.part.step, voter.backs());
        assert!(own(&settled) == own(self), "settled, it is another voter: {}", show(from_ref(self)));
        settled
    }

    /// Whether two of its words prove a wrong.
    fn wrong(&self) -> bool {
        shown(&self.said.iter().copied().collect())
    }
}

impl World {
    /// All that the dishonest voters may say. Of two together only what can help a block: a vote for none or a bad
    /// block does no more than a proposal that never comes.
    fn lies(self) -> Vec<(usize, Message)> {
        let lone = self.liars.len() == 1;
        // Two blocks at least where two are, or nothing could go wrong in one round.
        let blocks: Vec<Id> = (0..if lone { self.rounds } else { self.rounds.max(2) }).map(made).collect();
        let mut lies = Vec::new();
        for (liar, round) in self.liars.iter().flat_map(|liar| (0..self.rounds).map(move |round| (*liar, round))) {
            let mut said = if lone { vec![Said::First(None, None), Said::Second(None)] } else { vec![] };
            said.extend(blocks.iter().map(|&block| Said::Second(Some(block))));
            for rests in (0..round).map(Some).chain([None]) {
                said.extend(blocks.iter().map(|&block| Said::First(Some(block), rests)));
                let proposed = blocks.iter().chain(lone.then_some(&BAD)).filter(|_| proposer(round) == liar);
                said.extend(proposed.map(|&block| Said::Proposal(block, rests)));
            }
            lies.extend(said.into_iter().map(|said| (liar, Message { round, said })));
        }
        lies
    }

    /// What this voter may do next: hearing of these the least that makes it do something, or as its wait for the
    /// proposal ends.
    fn moves(self, one: &Voter, heard: &[(usize, Message)]) -> Vec<Voter> {
        let mut next = Vec::new();
        if one.last.is_some() || one.part.round >= self.rounds {
            return next;
        }
        let known = one.known();
        let new = heard.iter().copied().filter(|word| word.0 != one.part.me && !known.contains(word));
        let (proposals, votes): (Vec<_>, Vec<_>) =
            new.partition(|(_, message)| matches!(message.said, Said::Proposal(..)));
        let now = |message: &Message| message.round == one.part.round && one.part.now().proposal.is_none();
        let proposals: Vec<_> = proposals.into_iter().filter(|(_, message)| now(message)).map(Some).collect();
        let sets = sets(one, &votes);
        // One that is not fresh to a voter is as one that comes too late, too.
        for judge in [Sees(true), Sees(false)].into_iter().filter(|judge| judge.0 || self.liars.len() == 1) {
            if one.part.step == Step::First {
                let mut after = one.clone();
                after.waited((one.part.round, Step::First), &judge);
                next.push(after);
            }
            let mut least: Vec<Vec<(usize, Message)>> = Vec::new();
            for set in &sets {
                for proposal in [&None].into_iter().chain(&proposals) {
                    let set: Vec<_> = set.iter().chain(proposal).copied().collect();
                    if least.iter().any(|least| least.iter().all(|vote| set.contains(vote))) {
                        continue;
                    }
                    let mut after = one.clone();
                    after.told.extend(set.iter().filter(|(from, _)| Some(*from) == self.unshown).map(|(_, said)| said));
                    let honest = |from: &usize| self.unshown.is_some() && !self.liars.contains(from);
                    after.heard.extend(set.iter().filter(|(from, _)| honest(from)).map(|(_, said)| said));
                    if shown(&after.told) {
                        continue;
                    }
                    for &(from, message) in &set {
                        after.hears(from, message, &judge);
                    }
                    if after.did() == one.did() {
                        continue;
                    }
                    let unasked = after.said[one.said.len()..].iter().find(|message| match message.said {
                        Said::First(Some(BAD), _) => true,
                        Said::First(Some(block), None) => {
                            proposer(message.round) != one.part.me && !judge.fresh(&block, message.round)
                        }
                        _ => false,
                    });
                    assert!(unasked.is_none(), "a first vote for a block that is not good: {}", show(from_ref(&after)));
                    // A wait begun is no state of its own: all that follows from it follows from this one too.
                    while let Some(&wait) = after.waits.iter().find(|(_, step)| *step != Step::First) {
                        after.waited(wait, &judge);
                    }
                    least.push(set);
                    next.push(after);
                }
            }
        }
        // One stops as soon as it has signed: what it hears after that and signs nothing on is lost as it stops, so a
        // later stop leaves the same voter.
        if self.stops.is_none_or(|stops| one.stopped < stops) {
            let signed = |after: &Voter| {
                let written = one.said.len() + 1..=after.said.len();
                written.map(|written| after.again(written)).collect::<Vec<_>>()
            };
            let mut again: Vec<_> = next.iter().filter(|after| after.last.is_none()).flat_map(signed).collect();
            for voter in &mut again {
                voter.stopped += u32::from(self.stops.is_some());
            }
            next.extend(again);
        }
        for voter in &mut next {
            assert!(!voter.wrong(), "an honest voter proves itself wrong: {}", show(from_ref(voter)));
            voter.forget(self.liars);
            voter.kept.clear();
        }
        next
    }

    /// All that can happen: every state reached, as the honest voters' parts by number, and those parts. What a part
    /// may do next is worked out once for what the others have said. Those that differ only in whose votes a voter rests
    /// on are one ([`Voter::settled`]), or with `every` each, up to about so many. States in which a voter has a final
    /// block come first: what goes wrong then is found soon, and all are reached whatever the order.
    fn states(self, every: Option<usize>) -> (HashSet<State>, Vec<Packed>) {
        let (mut parts, mut saids) = (Numbered::new(), Numbered::new());
        let mut moves = HashMap::<_, Box<[u32]>>::new();
        // What each part said, by number, and whether it has a final block; and each part settled beside what all said.
        let (mut spoke, mut settled) = (Vec::<(u32, bool)>::new(), HashMap::<(u32, State), u32>::new());
        let lies = self.lies();
        let mut honest = self.honest();
        let first = [(); VOTERS - 1].map(|()| parts.number(Voter::new(honest.next().expect("one each")).pack()));
        let (mut seen, mut open, mut last) = (HashSet::from([first]), vec![first], Vec::new());
        while let Some(state) = last.pop().or_else(|| open.pop()) {
            if every.is_some_and(|most| seen.len() >= most) {
                break;
            }
            // Only what is worked out already, some hundreds of megabytes: worked out again where it is asked for again.
            if moves.len() > 4_000_000 {
                moves.clear();
            }
            if settled.len() > 4_000_000 {
                settled.clear();
            }
            let voters = state.map(|part| Voter::unpack(&parts.all[part as usize]));
            agree(&voters);
            let said = voters.each_ref().map(|voter| saids.number(voter.words()));
            for (at, voter) in voters.iter().enumerate() {
                let next = &*moves.entry((state[at], said)).or_insert_with(|| {
                    let words = said.iter().flat_map(|&said| &saids.all[said as usize]);
                    let words = words.filter(|(_, word)| word.round < self.rounds);
                    let heard: Vec<_> = words.chain(&lies).copied().collect();
                    self.moves(voter, &heard).into_iter().map(|voter| parts.number(voter.pack())).collect()
                });
                for &part in next {
                    let mut next = state;
                    next[at] = part;
                    for part in &parts.all[spoke.len()..] {
                        let voter = Voter::unpack(part);
                        spoke.push((saids.number(voter.words()), voter.last.is_some()));
                    }
                    let ended = next.iter().any(|part| spoke[*part as usize].1);
                    if every.is_none() {
                        let said = next.map(|part| spoke[part as usize].0);
                        next = next.map(|part| {
                            *settled.entry((part, said)).or_insert_with(|| {
                                let words: Vec<_> =
                                    said.iter().flat_map(|&said| &saids.all[said as usize]).copied().collect();
                                parts.number(Voter::unpack(&parts.all[part as usize]).settled(&words).pack())
                            })
                        });
                    }
                    let stopped: u32 = next.iter().map(|part| Voter::stops(&parts.all[*part as usize])).sum();
                    if self.stops.is_none_or(|stops| stopped <= stops) && seen.insert(next) {
                        if ended { &mut last } else { &mut open }.push(next);
                        if seen.len() % 1_000_000 == 0 {
                            let open = open.len() + last.len();
                            println!("  {} states, {open} open, {} parts", seen.len(), parts.all.len());
                        }
                    }
                }
            }
        }
        (seen, parts.all)
    }

    /// Holds the whole search against `states` of the parts `of`, those it has with the ones that differ in whose votes
    /// a voter rests on as one: each state reached, up to about `most`, is there once settled.
    fn covered(self, states: &HashSet<State>, of: &[Packed], most: usize) {
        let numbers: HashMap<_, _> = of.iter().zip(0..).collect();
        let (every, parts) = self.states(Some(most));
        let voters: Vec<_> = parts.iter().map(|part| Voter::unpack(part)).collect();
        let mut found = HashSet::new();
        for state in &every {
            let voters = state.map(|part| &voters[part as usize]);
            let words = voters.map(Voter::words).concat();
            // A part that is not there has no number, and no state holds this one.
            let number = |voter: &Voter| numbers.get(&voter.settled(&words).pack()).copied().unwrap_or(u32::MAX);
            let there: State = voters.map(number);
            assert!(states.contains(&there), "left out: {}", show(&voters.map(Clone::clone)));
            found.insert(there);
        }
        println!("  {} states of the whole search are {} of them", every.len(), found.len());
        assert!(found.len() < every.len());
    }

    fn honest(self) -> impl Iterator<Item = usize> {
        (0..VOTERS).filter(move |me| !self.liars.contains(me))
    }

    /// Every part each of the honest voters can come to if it may hear, in any order and at any time, all that the
    /// others ever say in any of theirs: more than can happen, and never less. Of those that differ only in what was
    /// heard the least, or with `every` each. Whether these are all: it ends before it fills the memory.
    fn alone(self, every: bool) -> (Vec<Vec<Packed>>, bool) {
        let mut parts: Vec<_> = self.honest().map(|me| Parts::new(&Voter::new(me), every)).collect();
        let (mut words, mut tried) = (vec![BTreeSet::new(); parts.len()], vec![0; parts.len()]);
        let (start, mut whole) = (std::time::Instant::now(), true);
        while let Some(at) = (0..parts.len()).find(|at| tried[*at] < parts[*at].all.len()) {
            let others = (0..parts.len()).filter(|other| *other != at).flat_map(|other| &words[other]);
            let others = others.filter(|(_, word): &&(usize, Message)| word.round < self.rounds);
            let heard: Vec<_> = others.copied().chain(self.lies()).collect();
            let before = words[at].len();
            while tried[at] < parts[at].all.len() {
                // So many at once that what follows from them is not in memory all at a time.
                let until = parts[at].all.len().min(tried[at] + 20_000);
                let open = &parts[at].all[tried[at]..until];
                let next = shared(open, |voters| {
                    let (mut said, mut next) = (BTreeSet::new(), HashSet::new());
                    for voter in voters.iter().flatten().map(|voter| Voter::unpack(voter)) {
                        said.extend(voter.words());
                        next.extend(self.moves(&voter, &heard).iter().map(Voter::pack));
                    }
                    (said, next)
                });
                tried[at] = until;
                for (said, next) in next {
                    words[at].extend(said);
                    for voter in &next {
                        parts[at].add(voter);
                    }
                }
                if parts[at].all.len() > MOST || start.elapsed() > LONGEST {
                    (whole, tried[at]) = (false, parts[at].all.len());
                    println!("  voter {at} of the honest: given up at {} parts in {:?}", tried[at], start.elapsed());
                    break;
                }
                if until % 1_000_000 == 0 {
                    println!("  voter {at} of the honest: {until} parts tried of {}", parts[at].all.len());
                }
            }
            if words[at].len() > before {
                // The others hear something new: each of their parts may go on from it.
                let goes_on = |other: &usize| *other != at && parts[*other].all.len() <= MOST;
                (0..parts.len()).filter(goes_on).for_each(|other| tried[other] = 0);
            }
        }
        (parts.into_iter().map(|parts| parts.all.into_iter().flatten().collect()).collect(), whole)
    }
}

/// What follows once messages come in time and the dishonest voter says nothing more: the others hand on their words
/// and what they rest on, and they decide, though it hands on each new block's proposal before the block has come. A
/// part's next step is worked out once for what the others have said.
struct Calm {
    world: World,
    parts: Numbered<Voter>,
    words: Numbered<Vec<(usize, Message)>>,
    /// A part of the search after the dishonest voter's last votes.
    lied: HashMap<u32, u32>,
    /// The words of a part, or what it rests on.
    said: HashMap<(u32, bool), u32>,
    /// A part after it was given these.
    given: HashMap<(u32, bool, State), u32>,
    /// A part after its waits ended.
    waited: HashMap<u32, u32>,
    /// From these all decide.
    ends: HashSet<State>,
}

impl Calm {
    fn new(world: World) -> Self {
        let (parts, words, lied, said) = (Numbered::new(), Numbered::new(), HashMap::new(), HashMap::new());
        let (given, waited, ends) = (HashMap::new(), HashMap::new(), HashSet::new());
        Self { world, parts, words, lied, said, given, waited, ends }
    }

    /// A voter that has heard the dishonest one say each of `lies` in each round.
    fn lied(&mut self, part: u32, voter: &Packed, lies: &[Said]) -> u32 {
        if let Some(&after) = self.lied.get(&part) {
            return after;
        }
        let mut voter = Voter::unpack(voter);
        for (round, &said) in (0..=self.world.rounds).flat_map(|round| lies.iter().map(move |said| (round, said))) {
            voter.hears(self.world.liars[0], Message { round, said }, &self.world);
        }
        let after = self.parts.number(voter);
        self.lied.insert(part, after);
        after
    }

    /// Everyone is given the others' words, or what they rest on.
    fn give(&mut self, state: State, rests: bool) -> State {
        let given = state.map(|part| {
            *self.said.entry((part, rests)).or_insert_with(|| {
                let voter = &self.parts.all[part as usize];
                self.words.number(if rests { voter.part.rests() } else { voter.words() })
            })
        });
        state.map(|part| {
            *self.given.entry((part, rests, given)).or_insert_with(|| {
                let mut voter = self.parts.all[part as usize].clone();
                let known = voter.known();
                for words in given.map(|given| &self.words.all[given as usize]) {
                    if rests {
                        let acts = voter.part.handed(words, &self.world);
                        voter.act(acts);
                    }
                    for &(from, message) in words.iter().filter(|word| !rests && !known.contains(word)) {
                        let new = made(message.round);
                        if message.said == Said::Proposal(new, None) {
                            let acts = voter.part.handed(&[(from, message)], &Lacks(self.world, new));
                            voter.act(acts);
                        }
                        voter.hears(from, message, &self.world);
                    }
                }
                self.parts.number(voter)
            })
        })
    }

    fn wait(&mut self, part: u32) -> u32 {
        *self.waited.entry(part).or_insert_with(|| {
            let mut voter = self.parts.all[part as usize].clone();
            for wait in voter.waits.clone() {
                voter.waited(wait, &self.world);
            }
            self.parts.number(voter)
        })
    }

    fn decides(&mut self, start: State) {
        let (mut state, mut path) = (start, Vec::new());
        for _ in 0..16 * VOTERS {
            if !self.ends.contains(&state) {
                path.push(state);
                let voters = state.map(|part| self.parts.all[part as usize].clone());
                agree(&voters);
                if voters.iter().any(|voter| voter.last.is_none()) {
                    let heard = self.give(state, false);
                    let after = self.give(heard, true);
                    // Nothing more to say: the waits end.
                    state = if after == state { state.map(|part| self.wait(part)) } else { after };
                    continue;
                }
            }
            self.ends.extend(path);
            return;
        }
        let shown = [start, state].map(|state| show(&state.map(|part| self.parts.all[part as usize].clone())));
        panic!("the votes stop: {}, and later: {}", shown[0], shown[1]);
    }
}

/// No votes, then each set of up to three of one round and kind from different voters, smaller sets first; of these
/// those with which two thirds have voted, or in a later round more than a third.
fn sets(one: &Voter, votes: &[(usize, Message)]) -> Vec<Vec<(usize, Message)>> {
    let alike = |last: &Message, vote: &Message| last.round == vote.round && last.said.like(vote.said);
    let mut sets: Vec<Vec<(usize, Message)>> = vec![Vec::new()];
    let mut from = 0;
    for _ in 1..VOTERS {
        let to = sets.len();
        for at in from..to {
            for vote in votes {
                if sets[at].last().is_none_or(|last| last.0 < vote.0 && alike(&last.1, &vote.1)) {
                    sets.push(sets[at].iter().chain([vote]).copied().collect());
                }
            }
        }
        from = to;
    }
    sets.retain(|set| {
        let Some((_, Message { round, said })) = set.first() else { return true };
        let heard = one.part.rounds.get(round).into_iter().flat_map(|heard| &heard.votes);
        let mut there: BTreeSet<usize> = heard.filter(|(_, other)| other.like(*said)).map(|(from, _)| *from).collect();
        there.extend(set.iter().map(|(from, _)| from));
        there.len() >= if *round > one.part.round { 2 } else { 3 }
    });
    sets
}

/// No voter has a bad block final, and no two have different ones unless more than a third are shown by two votes each,
/// of those the honest hold.
fn agree(voters: &[Voter]) {
    let last: BTreeSet<Id> = voters.iter().filter_map(|voter| voter.last).collect();
    let known: BTreeSet<_> = voters.iter().filter(|_| last.len() > 1).flat_map(Voter::known).collect();
    let shown = |of: usize| {
        let words = known.iter().filter(|(from, _)| *from == of);
        words.clone().any(|(_, one)| words.clone().any(|(_, other)| one.against(*other)))
    };
    let shown = (0..VOTERS).filter(|of| shown(*of)).count();
    assert!(last.len() < 2 || 3 * shown > VOTERS, "two blocks are final, {shown} shown: {}", show(voters));
    assert!(!last.contains(&BAD), "a bad block is final: {}", show(voters));
}

fn show(voters: &[Voter]) -> String {
    let short = |block: Id| block[0];
    let one = |voter: &Voter| {
        let part = &voter.part;
        let said = voter.known().into_iter().map(|(from, Message { round, said })| match said {
            Said::Proposal(block, rests) => format!("{round}: {from} proposes {} {rests:?}", short(block)),
            Said::First(vote, rests) => format!("{round}: {from} first {:?} {rests:?}", vote.map(short)),
            Said::Second(vote) => format!("{round}: {from} second {:?}", vote.map(short)),
        });
        let (bound, last) = (part.bound.map(|(round, block)| (round, short(block))), voter.last.map(short));
        let said: Vec<_> = said.collect();
        format!("\n{} in {} {:?}, bound {bound:?}, final {last:?}, knows {said:?}", part.me, part.round, part.step)
    };
    voters.iter().map(one).collect()
}

/// What `work` makes of the parts of `all`, one for each two of the processors.
fn shared<T: Sync, U: Send>(all: &[T], work: impl Fn(&[T]) -> U + Sync) -> Vec<U> {
    let threads = thread::available_parallelism().map_or(1, usize::from).div_ceil(2);
    thread::scope(|scope| {
        let work = &work;
        let parts: Vec<_> =
            all.chunks(all.len().div_ceil(threads).max(1)).map(|part| scope.spawn(move || work(part))).collect();
        parts.into_iter().map(|part| part.join().expect("no panic")).collect()
    })
}

/// Things by number, each once.
struct Numbered<T> {
    all: Vec<T>,
    by: RandomState,
    /// The number of the one with this hash; of more with the same, each has the next hash free.
    numbers: HashMap<u64, u32>,
}

impl<T: Eq + Hash> From<T> for Numbered<T> {
    fn from(first: T) -> Self {
        let mut numbered = Self::new();
        numbered.number(first);
        numbered
    }
}

impl<T: Eq + Hash> Numbered<T> {
    fn new() -> Self {
        Self { all: Vec::new(), by: RandomState::new(), numbers: HashMap::new() }
    }

    fn number(&mut self, one: T) -> u32 {
        let mut hash = self.by.hash_one(&one);
        while let Some(&known) = self.numbers.get(&hash) {
            if self.all[known as usize] == one {
                return known;
            }
            hash = hash.wrapping_add(1);
        }
        let number = u32::try_from(self.all.len()).expect("fewer");
        self.numbers.insert(hash, number);
        self.all.push(one);
        number
    }
}

/// The parts one voter can come to. What it heard decides nothing it does, only which others it fits beside: so of those
/// that differ in nothing else, one that heard all that another did, and more, is left out. The other can do whatever it
/// can, and fits beside at least as many.
struct Parts {
    all: Vec<Option<Packed>>,
    /// Without what it heard, which are its last bytes, the numbers of those kept.
    alike: HashMap<Packed, Vec<u32>>,
    /// Whether none is left out: to compare with.
    every: bool,
}

impl Parts {
    fn new(first: &Voter, every: bool) -> Self {
        let mut parts = Self { all: Vec::new(), alike: HashMap::new(), every };
        parts.add(&first.pack());
        parts
    }

    /// Where what it heard begins: each word is four bytes, after their count.
    fn split(part: &Packed) -> usize {
        part.len() - 4 * Voter::unpack(part).heard.len()
    }

    fn add(&mut self, part: &Packed) {
        let at = Self::split(part);
        let within = |some: &[u8], more: &[u8]| some.chunks(4).all(|word| more.chunks(4).any(|other| other == word));
        let (all, heard) = (&mut self.all, &part[at..]);
        let alike = self.alike.entry(part[..at - 1].into()).or_default();
        let known = |other: &u32| all[*other as usize].as_ref().map(|other| &other[at..]).expect("one kept");
        if alike.iter().map(known).any(|other| if self.every { other == heard } else { within(other, heard) }) {
            return;
        }
        if !self.every {
            let more: Vec<u32> = alike.iter().copied().filter(|other| within(heard, known(other))).collect();
            alike.retain(|other| !more.contains(other));
            for other in more {
                all[other as usize] = None;
            }
        }
        alike.push(u32::try_from(all.len()).expect("fewer"));
        all.push(Some(part.clone()));
    }
}

/// Searches so many rounds, each of these voters dishonest in turn, the others stopping so often. From each state the dishonest one falls silent, at once,
/// after it has voted for two made-up blocks, or for one that was made with rounds that never were named.
fn search(rounds: u32, stops: Option<u32>, liars: &[&'static [usize]]) {
    let made_up = MADE_UP.map(|block| [Said::First(Some(block), None), Said::Second(Some(block))]).concat();
    let unnamed = (0..rounds).map(|round| [1, 2].map(|on| Said::First(Some(made(round)), Some(rounds + on))).to_vec());
    let last: Vec<Vec<Said>> = [vec![], made_up].into_iter().chain(unnamed).collect();
    for &liars in liars {
        let world = World { liars, unshown: None, rounds, stops };
        let (states, parts) = world.states(None);
        println!(
            "{liars:?} dishonest, {rounds} rounds, {stops:?} stops: {} states of {} parts",
            states.len(),
            parts.len()
        );
        // More of two rounds than this does not fit beside them.
        if rounds > 1 {
            world.covered(&states, &parts, 3_000_000);
        }
        // Those whose voters said the same share the most of what is worked out, which is forgotten in time.
        let mut saids = Numbered::new();
        let said: Vec<u32> = parts.iter().map(|part| saids.number(Voter::unpack(part).words())).collect();
        let mut states: Vec<_> = states.into_iter().collect();
        states.sort_unstable_by_key(|state| state.map(|part| said[part as usize]));
        for (at, some) in states.chunks(1_000_000).enumerate() {
            shared(some, |states| {
                for words in &last {
                    let mut calm = Calm::new(world);
                    for state in states {
                        if calm.parts.all.len() > 10_000 {
                            calm = Calm::new(world);
                        }
                        let lied = state.map(|part| calm.lied(part, &parts[part as usize], words));
                        calm.decides(lied);
                    }
                }
            });
            println!("  the honest decide from {} of them", at * 1_000_000 + some.len());
        }
    }
}

/// Whether two of one voter's words prove a wrong.
fn shown(said: &BTreeSet<Message>) -> bool {
    said.iter().any(|one| said.range(*one..).any(|other| one.against(*other)))
}

/// Two dishonest voters and the one of them who never says two things that show it: every case that differs, for 2 and 3
/// propose in none of the first two rounds.
const TWO: [(&[usize], usize); 7] =
    [(&[0, 1], 0), (&[2, 3], 2), (&[1, 2], 1), (&[1, 2], 2), (&[0, 2], 0), (&[0, 2], 2), (&[0, 1], 1)];

/// Searches one round and then two with two of the voters dishonest: every part each honest voter can come to, and no two
/// of theirs that fit together have different blocks final. What a fault makes possible in one round is found there, where
/// two may hold more parts than fit.
fn search_two(cases: &[(&'static [usize], usize)]) {
    for (&(liars, unshown), rounds) in cases.iter().flat_map(|case| [(case, 1), (case, 2)]) {
        let start = std::time::Instant::now();
        let world = World { liars, unshown: Some(unshown), rounds, stops: None };
        let (parts, whole) = world.alone(false);
        let of: Vec<usize> = parts.iter().map(Vec::len).collect();
        let me: Vec<usize> = world.honest().collect();
        // One part for all that end alike in what is asked here: the final block, what it heard of the other honest one,
        // what it said and what it was told, each a set of the words by number.
        let mut words = Numbered::new();
        let mut set = |of: &mut dyn Iterator<Item = (usize, Message)>| {
            of.fold(0, |set, word| set | 1_u128.checked_shl(words.number(word)).expect("a few words"))
        };
        // What a voter heard decides nothing it does: without that these are the parts, and the ends, of a search that
        // kept only what its part still has.
        let bare = [0, 1].map(|at| {
            let bare = |voter: Voter| Voter { heard: BTreeSet::new(), ..voter }.pack();
            parts[at].iter().map(|part| bare(Voter::unpack(part))).collect::<HashSet<_>>().len()
        });
        let mut fewer = [(); 2].map(|()| HashSet::new());
        let ends = [0, 1].map(|at| {
            let mut ends = HashSet::new();
            for voter in parts[at].iter().map(|part| Voter::unpack(part)) {
                assert!(!shown(&voter.told), "one never shown is");
                if let Some(last) = voter.last {
                    let heard = set(&mut voter.heard.iter().map(|said| (me[1 - at], *said)));
                    let has = set(&mut voter.known().into_iter().filter(|(from, _)| *from == me[1 - at]));
                    assert_eq!(has & !heard, 0, "it has a word it never heard: {}", show(from_ref(&voter)));
                    let told = set(&mut voter.told.iter().map(|said| (unshown, *said)));
                    let said = set(&mut voter.words().into_iter());
                    fewer[at].insert((last, has, said, told));
                    ends.insert((last, heard, said, told));
                }
            }
            // Of those that end with the same block and words, the ones that heard and were told least: what fits beside
            // another fits beside each of these it has more than.
            let mut ends: Vec<_> = ends.into_iter().collect();
            ends.sort_unstable_by_key(|(_, heard, _, told)| heard.count_ones() + told.count_ones());
            let mut least: HashMap<(Id, u128), Vec<(u128, u128)>> = HashMap::new();
            for (last, heard, said, told) in ends {
                let kept = least.entry((last, said)).or_default();
                if !kept.iter().any(|(some, few)| some & !heard == 0 && few & !told == 0) {
                    kept.push((heard, told));
                }
            }
            let ends = least
                .into_iter()
                .flat_map(|((last, said), kept)| kept.into_iter().map(move |(heard, told)| (last, heard, said, told)));
            ends.collect::<Vec<_>>()
        });
        drop(parts);
        for ends in &ends {
            // An honest proposer makes one block a round.
            let more = ends.iter().any(|end| end.0 != ends[0].0);
            assert!(more || !whole || rounds == 1 && !liars.contains(&proposer(0)), "more than one block can be final");
        }
        println!("  {of:?} parts, {:?} that end apart", ends.each_ref().map(Vec::len));
        println!("  {bare:?} and {:?} without what each heard", fewer.each_ref().map(HashSet::len));
        let mut pairs = words.all.iter().flat_map(|(_, one)| words.all.iter().map(move |(_, other)| (one, other)));
        assert!(pairs.all(|(one, other)| one.against(*other) == other.against(*one)), "against goes both ways");
        let list =
            |set: u128| words.all.iter().enumerate().filter(move |(at, _)| set >> at & 1 == 1).map(|(_, word)| word);
        shared(&ends[0], |some| {
            for &(last, heard, said, told) in some {
                // What the one never shown did not say beside what this one was told.
                let shows = |(_, word): &&(usize, Message)| list(told).any(|(_, told)| told.against(*word));
                let against = words.all.iter().enumerate().filter(|(_, word)| word.0 == unshown && shows(word));
                let against = against.fold(0, |set, (at, _)| set | 1_u128 << at);
                for &(other_last, other_heard, other_said, other_told) in &ends[1] {
                    let fits = last != other_last
                        && heard & !other_said == 0
                        && other_heard & !said == 0
                        && against & other_told == 0;
                    assert!(
                        !fits,
                        "two blocks are final and {unshown} is not shown: {:?}",
                        [said, told, other_said, other_told].map(|set| list(set).collect::<Vec<_>>())
                    );
                }
            }
        });
        // Two final blocks among some of the parts are a fault found; none among them is no answer.
        assert!(whole, "given up, with no answer: {of:?} parts");
        println!(
            "{liars:?} dishonest, {unshown} never shown, rounds {rounds}: {of:?} parts, {:?}",
            ends.each_ref().map(Vec::len)
        );
        println!("  {:.1} s", start.elapsed().as_secs_f64());
    }
}

/// In one round, where all of them fit: what is left out is nothing but parts that heard more than one that is kept.
#[test]
fn the_parts_left_out_heard_all_that_one_kept_did() {
    for (liars, unshown) in TWO {
        let world = World { liars, unshown: Some(unshown), rounds: 1, stops: None };
        for (every, kept) in world.alone(true).0.iter().zip(world.alone(false).0) {
            let mut alike: HashMap<Packed, Vec<BTreeSet<Message>>> = HashMap::new();
            for mut voter in every.iter().map(|part| Voter::unpack(part)) {
                let heard = std::mem::take(&mut voter.heard);
                alike.entry(voter.pack()).or_default().push(heard);
            }
            let least = alike.into_iter().flat_map(|(part, heard)| {
                let none_less =
                    |one: &&BTreeSet<Message>| !heard.iter().any(|other| other != *one && other.is_subset(one));
                let least: Vec<_> = heard.iter().filter(none_less).cloned().collect();
                least.into_iter().map(move |heard| Voter { heard, ..Voter::unpack(&part) }.pack())
            });
            let least: HashSet<Packed> = least.collect();
            assert!(!least.is_empty() && kept.len() == least.len() && kept.iter().all(|part| least.contains(part)));
            println!("{liars:?} dishonest, {unshown} never shown: {} parts, {} kept", every.len(), kept.len());
        }
    }
}

/// One that heard less is tried though it comes after one that heard more, and in whatever order they come the same are
/// kept: two of which neither heard all that the other did both are.
#[test]
fn whichever_part_comes_first_the_same_are_kept() {
    let said = |round, block| Message { round, said: Said::Second(block) };
    let [one, two, three] = [said(0, Some(made(0))), said(0, None), said(1, None)];
    let part = |heard: &[Message]| Voter { heard: heard.iter().copied().collect(), ..Voter::new(3) }.pack();
    let [more, less, other] = [part(&[one, two]), part(&[one]), part(&[two, three])];
    for order in [[0, 1, 2], [0, 2, 1], [1, 0, 2], [1, 2, 0], [2, 0, 1], [2, 1, 0]] {
        let mut parts = Parts { all: Vec::new(), alike: HashMap::new(), every: false };
        for (at, which) in order.into_iter().enumerate() {
            let (before, comes) = (parts.all.len(), [&more, &less, &other][which]);
            parts.add(comes);
            let left_out = which == 0 && order[..at].contains(&1);
            assert_eq!(parts.all.len() - before, usize::from(!left_out), "a new one is still to be tried");
            assert!(left_out || parts.all.last() == Some(&Some(comes.clone())));
        }
        let kept: HashSet<Packed> = parts.all.into_iter().flatten().collect();
        assert_eq!(kept, HashSet::from([less.clone(), other.clone()]));
    }
    // The whole search too, whose sets come in another order each time.
    let world = World { liars: &[0, 1], unshown: Some(0), rounds: 1, stops: None };
    let kept = || world.alone(false).0.into_iter().map(|parts| parts.into_iter().collect::<HashSet<_>>());
    assert!(kept().eq(kept()));
}

/// Each voter alone.
const EACH: &[&[usize]] = &[&[0], &[1], &[2], &[3]];

#[test]
fn one_round_in_any_order_leaves_no_two_final_and_no_stop() {
    search(1, None, EACH);
}

/// Each state of the whole search, settled, is one of those searched.
#[test]
fn states_that_differ_in_whose_votes_they_rest_on_are_one() {
    for &liars in EACH {
        let world = World { liars, unshown: None, rounds: 1, stops: None };
        let (states, parts) = world.states(None);
        world.covered(&states, &parts, usize::MAX);
    }
}

/// Every order of these.
fn orders<T: Clone>(of: &[T]) -> Vec<Vec<T>> {
    let first = |at: usize| {
        let mut rest = of.to_vec();
        let one = rest.remove(at);
        orders(&rest).into_iter().map(move |rest| [vec![one.clone()], rest].concat())
    };
    if of.is_empty() { vec![vec![]] } else { (0..of.len()).flat_map(first).collect() }
}

/// A search that forgot what a voter had heard gave voter 3 a second vote here, on the first votes of 0 and its own.
#[test]
fn no_second_vote_comes_of_the_first_votes_of_two() {
    let (one, other) = (made(0), made(1));
    let first = |block| Said::First(Some(block), None);
    let said = [
        (0, Said::Proposal(one, None)),
        (0, first(one)),
        (0, first(other)),
        (0, Said::Second(Some(one))),
        (1, first(other)),
        (1, Said::Second(Some(one))),
        (2, first(other)),
    ];
    let second = Message { round: 0, said: Said::Second(Some(one)) };
    for order in orders(&said) {
        let mut voter = Voter::new(3);
        for (from, said) in order {
            voter.hears(from, Message { round: 0, said }, &Sees(true));
            assert!(!voter.said.contains(&second), "on two first votes: {}", show(from_ref(&voter)));
        }
        assert!(voter.said.contains(&Message { round: 0, said: first(one) }), "it gave the block its first vote");
        // The one word that was never said: with it there are three.
        voter.hears(2, Message { round: 0, said: first(one) }, &Sees(true));
        assert!(voter.said.contains(&second), "on three: {}", show(from_ref(&voter)));
    }
}

#[test]
fn two_blocks_final_show_more_than_a_third_by_two_votes_each() {
    search_two(&TWO[..1]);
}

#[test]
#[ignore = "takes some minutes on half the processors: for a change of the rules"]
fn two_blocks_final_show_it_whichever_two_are_dishonest() {
    search_two(&TWO[1..]);
}

#[test]
#[ignore = "takes many minutes on all processors: for a change of the rules"]
fn two_rounds_in_any_order_leave_no_two_final_and_no_stop() {
    search(2, Some(0), EACH);
}

#[test]
#[ignore = "takes many minutes on all processors: for a change of the rules"]
fn two_rounds_with_a_voter_that_stops_leave_no_two_final_and_no_stop() {
    search(2, Some(1), &EACH[3..]);
}
