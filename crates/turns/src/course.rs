//! The course of the relays' blocks: what follows from each of them for the next, kept by a node with its state and by
//! a wallet with its notes. The step and the turn it is in, the last mined block whose reward came in, the draw, whose
//! each place is, each relay's links and the relays that vote.

use super::known::Known;
use super::saved::{list, listed, maybe, number, numbers, read_relays, relays, take};
use super::{Anchor, Draw, EPOCH, Link, Links, Voter, Voters, begins, holder, order};
use chain::Header;
use hash::Digest;
use std::collections::{BTreeMap, VecDeque};
use std::ops::Range;

/// The most mined blocks whose rewards come in with one block, so that the first after a long wait is not days of them.
/// Provisional.
pub const TAKEN: usize = 288;

/// How many steps, the one that runs among them, a course knows the first block's number of at the least. The step of a
/// block before those is asked for to learn that a vote given after it is punished no more, and for nothing else.
const STEPS: u64 = money::HOLD + 1;
const _: () = assert!(money::SHORT_HOLD <= money::HOLD, "no height punishes for longer");

type Name = [u8; 32];

/// The places of an epoch: the draw's value and the relays, both as they stood when it was drawn.
type Drawn = (Digest, Vec<Voter>);

/// What follows from the relays' blocks so far for the next.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Course {
    anchor: Anchor,
    /// The step that runs: the last block's height, by the clock.
    pub(crate) step: u64,
    /// The time of the relays' last block, 0 before the first.
    turn: u64,
    /// The last mined block whose reward came in: its height on the mined chain and its ID.
    mined: (u64, Digest),
    /// Of each step after the anchor's, but for those let go ([`STEPS`]), the number of the first block that came in it
    /// or later.
    pub(crate) begun: VecDeque<u64>,
    draw: Draw,
    voters: Voters,
    /// The epoch of the first place not settled and the one after it.
    drawn: VecDeque<Drawn>,
    /// Each relay's chains of links, by the places they are for: at most the one that counts, the next epoch's and one
    /// for the epochs not drawn yet ([`Course::joins`]).
    pub(crate) links: BTreeMap<Name, Vec<Links>>,
    pub(crate) known: Known,
}

/// The place a block settles, if one is open at its time, with the link it shows for it.
pub struct Settling {
    /// Whether a place is open.
    pub open: bool,
    /// Whose it is, if anybody's.
    pub by: Option<Name>,
    /// The link, and that relay's chains with it.
    shown: Option<(Link, Vec<Links>)>,
}

impl Settling {
    /// None is open for the block, or it is a mined one, which settles none.
    #[must_use]
    pub fn closed() -> Settling {
        Settling { open: false, by: None, shown: None }
    }

    /// Whether the block shows the place's link.
    #[must_use]
    pub fn shown(&self) -> bool {
        self.shown.is_some()
    }
}

/// A course as it was before a block: what the block changed of it.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Before {
    step: u64,
    turn: u64,
    mined: (u64, Digest),
    /// The numbers of the steps it let go, the oldest first.
    gone: Vec<u64>,
    settled: Option<(Draw, Voters)>,
    drawn: Option<Drawn>,
    /// The chains relays had, none if there were none.
    links: Vec<(Name, Vec<Links>)>,
}

impl Course {
    /// The course at its anchor, the block of this height, `time` and `id`, with the `value` code reads of it, the
    /// relays registered then, and the end of each one's chain of links whose word carries one, with the word's time.
    #[must_use]
    pub fn new(
        anchor: Anchor,
        id: Digest,
        value: Digest,
        voters: Vec<Voter>,
        ends: Vec<(Name, (Link, u64))>,
    ) -> Course {
        let drawn = VecDeque::from([(value, voters.clone()), (value, voters.clone())]);
        Course {
            step: anchor.height,
            turn: 0,
            mined: (anchor.height, id),
            begun: VecDeque::new(),
            draw: Draw::new(&anchor, value),
            voters: Voters::new(voters),
            drawn,
            links: ends.into_iter().map(|(name, end)| (name, vec![Links::new(end, 0)])).collect(),
            known: Known::default(),
            anchor,
        }
    }

    /// The last mined block that carried payments before relays made the blocks.
    #[must_use]
    pub fn anchor(&self) -> &Anchor {
        &self.anchor
    }

    /// The draw.
    #[must_use]
    pub fn draw(&self) -> &Draw {
        &self.draw
    }

    /// The relays that vote on the next block, in order of name.
    #[must_use]
    pub fn voters(&self) -> &[Voter] {
        self.voters.counted()
    }

    /// Those with coins in the order they propose the block after the last, the `number`th ([`order`]).
    #[must_use]
    pub fn proposers(&self, number: u64) -> Vec<Voter> {
        let voters = self.voters();
        let coins: Vec<u64> = voters.iter().map(|(_, coins)| *coins).collect();
        order(self.draw.lagged(), number, &coins).into_iter().map(|at| voters[at]).collect()
    }

    /// Whether the relay is in a list that counts or will: then its bond still answers for its votes.
    #[must_use]
    pub fn lists(&self, name: &Name) -> bool {
        self.voters.has(name)
    }

    /// Whether an epoch that is drawn already may give the relay a place: its name is its own until then.
    #[must_use]
    pub fn deals(&self, name: &Name) -> bool {
        self.drawn.iter().any(|(_, relays)| relays.iter().any(|(of, _)| of == name))
    }

    /// The last mined block whose reward came in: its height on the mined chain and its ID.
    #[must_use]
    pub fn mined(&self) -> (u64, Digest) {
        self.mined
    }

    /// The time of the relays' last block, 0 before the first.
    #[must_use]
    pub fn turn(&self) -> u64 {
        self.turn
    }

    /// The step a block of this `time` is in.
    #[must_use]
    pub fn step(&self, time: u64) -> u64 {
        self.anchor.step(self.step, time)
    }

    /// Whether a relay's block may have this `time` ([`begins`]).
    #[must_use]
    pub fn begins(&self, time: u64) -> bool {
        begins(time, self.turn)
    }

    /// The step of the block that is `number`th: below the anchor each height has one. Of a block in a step let go it
    /// is the last of those, so long ago that no vote after it is punished either.
    #[must_use]
    pub fn of(&self, number: u64) -> u64 {
        let since = self.begun.len() - self.begun.partition_point(|first| *first <= number);
        if number <= self.anchor.height { number } else { self.step.saturating_sub(since as u64) }
    }

    /// The last of `mined`, blocks of the mined chain in their order, if they stand on the last one whose reward came
    /// in and are no more than one block brings in: that one itself if there are none.
    #[must_use]
    pub fn after<'a>(&self, mined: impl ExactSizeIterator<Item = &'a Header>) -> Option<(u64, Digest)> {
        (mined.len() <= TAKEN).then_some(())?;
        mined.into_iter().try_fold(self.mined, |(height, id), h| {
            (h.difficulty > 0 && h.prev == id && h.height == height + 1).then(|| (h.height, h.id()))
        })
    }

    /// The place open at `time` and whose it is.
    #[must_use]
    pub fn open(&self, time: u64) -> Option<(u64, Option<Name>)> {
        let place = self.draw.open(&self.anchor, time)?;
        Some((place, self.whose(place)))
    }

    /// Whose `place` is, one of those not settled whose epoch is drawn.
    pub(crate) fn whose(&self, place: u64) -> Option<Name> {
        let ahead = (place / EPOCH).checked_sub(self.draw.place() / EPOCH)?;
        let (value, relays) = self.drawn.get(usize::try_from(ahead).ok()?)?;
        let coins: Vec<u64> = relays.iter().map(|(_, coins)| *coins).collect();
        holder(value, place, &coins).map(|at| relays[at].0)
    }

    /// Whether `link` is the one for `place`, open or not, if it is not settled and its epoch is drawn: which link that
    /// is does not hang on what becomes of the places before it. It may take [`super::SILENT`] hashes, once.
    #[must_use]
    pub fn fits(&self, place: u64, link: &Link) -> bool {
        place >= self.draw.place() && self.whose(place).is_some_and(|name| self.showing(&name, place, link).is_some())
    }

    /// The chains of the relay `name` once it has shown `link` for `place`, if it is that place's.
    fn showing(&self, name: &Name, place: u64, link: &Link) -> Option<Vec<Links>> {
        let mut chains = self.links.get(name)?.clone();
        let chain = chains.iter_mut().rfind(|chain| chain.from <= place)?;
        chain.take(name, place, link, &self.known).then_some(chains)
    }

    /// How far below the end of its chain the relay `name`'s link for `place` lies ([`super::link`]).
    #[must_use]
    pub fn down(&self, name: &Name, place: u64) -> Option<u64> {
        self.links.get(name)?.iter().rfind(|chain| chain.from <= place)?.down(place)
    }

    /// Until when the word was good whose chain that link is of: with the relay's key it gives the chain's seed.
    #[must_use]
    pub fn until(&self, name: &Name, place: u64) -> Option<u64> {
        Some(self.links.get(name)?.iter().rfind(|chain| chain.from <= place)?.until)
    }

    /// Until when each word was good that brought one of the chains the relay `name` has, the one that counts first.
    #[must_use]
    pub fn words(&self, name: &Name) -> Vec<u64> {
        self.links.get(name).into_iter().flatten().map(|chain| chain.until).collect()
    }

    /// The place a relay's block of this `time` settles, with this `link` or with none. `None` if the link is not that
    /// place's, or no place is open for it.
    #[must_use]
    pub fn settling(&self, time: u64, link: Option<&Link>) -> Option<Settling> {
        let open = self.open(time);
        let by = open.and_then(|(_, by)| by);
        let Some(link) = link else { return Some(Settling { open: open.is_some(), by, shown: None }) };
        let ((place, _), name) = (open?, by?);
        Some(Settling { open: true, by, shown: Some((*link, self.showing(&name, place, link)?)) })
    }

    /// The course as it is, for the next block to write into what it changes.
    #[must_use]
    pub fn before(&self) -> Before {
        let (step, turn, mined) = (self.step, self.turn, self.mined);
        Before { step, turn, mined, gone: vec![], settled: None, drawn: None, links: vec![] }
    }

    /// Passes to the next step, `number` being the number of the next block.
    pub fn pass(&mut self, number: u64) {
        self.step += 1;
        self.begun.push_back(number);
    }

    /// The relay `name` has another chain of links that ends in `end`, by a word good until that time. Its first is for
    /// the first place of the first epoch not drawn yet, and until then the chains it had stand.
    ///
    /// That is the rule the draw rests on: **a link is bound by a block before anyone can know the value it will be mixed
    /// with.** A whole epoch of other relays' links lies between the block that brings an end and the first place it is
    /// for. If the chain counted for a place whose value before is known, whoever holds that place could try ends until
    /// the link gave the value it wants, and so deal itself the places of the next epoch, and choose every chance that
    /// code reads.
    pub fn joins(&mut self, name: Name, end: (Link, u64), before: &mut Before) {
        let (place, from) = (self.draw.place(), (self.draw.place() / EPOCH + 2) * EPOCH);
        let had = self.links.get(&name).cloned().unwrap_or_default();
        let counts = had.iter().rposition(|chain| chain.from <= place).unwrap_or(0);
        // Those that are over go, and one that waited for the same places gives way.
        let mut chains: Vec<Links> = had[counts..].iter().filter(|chain| chain.from < from).cloned().collect();
        chains.push(Links::new(end, from));
        self.links.insert(name, chains);
        before.links.push((name, had));
    }

    /// Takes a block, a relay's of this `turn` or a mined one, with which the rewards of the mined blocks up to `mined`
    /// came in, and which settles `settling`, `now` being the relays registered after it. Returns the heights whose
    /// steps code can read from now on, all with the draw's value now.
    pub fn take(
        &mut self,
        (turn, mined): (Option<u64>, (u64, Digest)),
        settling: Settling,
        now: Vec<Voter>,
        before: &mut Before,
    ) -> Range<u64> {
        (self.turn, self.mined) = (turn.unwrap_or(self.turn), mined);
        // A mined block lets none go: the step of the last final one is asked for however many pass with those alone.
        while turn.is_some() && self.begun.len() as u64 > STEPS {
            before.gone.extend(self.begun.pop_front());
        }
        if !settling.open {
            return 0..0;
        }
        before.settled = Some((self.draw.clone(), self.voters.clone()));
        let link = settling.shown.map(|(link, chains)| {
            before.links.extend(settling.by.map(|name| (name, self.links.insert(name, chains).unwrap_or_default())));
            link
        });
        let read = self.draw.settle(&self.anchor, link.as_ref());
        self.voters.settle(now);
        if self.draw.draws().is_some() {
            self.drawn.push_back((*self.draw.value(), self.voters().to_vec()));
            before.drawn = self.drawn.pop_front();
            self.forgets(before);
        }
        read
    }

    /// Lets go of the links of relays that have no place and will get none before they join again.
    fn forgets(&mut self, before: &mut Before) {
        let gone: Vec<Name> =
            self.links.keys().filter(|name| !self.voters.has(name) && !self.deals(name)).copied().collect();
        before.links.extend(gone.into_iter().filter_map(|name| self.links.remove_entry(&name)));
    }

    /// Takes the last block off again, given what it changed. Only the latest [`Before`] fits.
    pub fn undo(&mut self, before: Before) {
        before.gone.into_iter().rev().for_each(|first| self.begun.push_front(first));
        for _ in before.step..self.step {
            self.begun.pop_back();
        }
        (self.step, self.turn, self.mined) = (before.step, before.turn, before.mined);
        if let Some(drawn) = before.drawn {
            self.drawn.pop_back();
            self.drawn.push_front(drawn);
        }
        if let Some((draw, voters)) = before.settled {
            (self.draw, self.voters) = (draw, voters);
        }
        for (name, chains) in before.links.into_iter().rev() {
            if chains.is_empty() {
                self.links.remove(&name)
            } else {
                self.links.insert(name, chains)
            };
        }
    }

    /// What of the course a header's `state` commits to: all but which numbers each step had, which the headers show.
    #[must_use]
    pub fn committed(&self) -> Vec<u8> {
        let mut b = Vec::new();
        numbers(&mut b, &[self.anchor.height, self.anchor.time, self.step, self.turn, self.mined.0]);
        b.extend(self.mined.1);
        self.draw.put(&mut b);
        self.voters.put(&mut b);
        list(&mut b, &self.drawn, drawn);
        list(&mut b, &self.links, chains);
        b
    }

    /// The course as bytes, for whoever keeps it.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut b = self.committed();
        list(&mut b, &self.begun, |b, first| numbers(b, &[*first]));
        b
    }

    /// The course [`Course::encode`] wrote, from the front of `b`.
    #[must_use]
    pub fn decode(b: &mut &[u8]) -> Option<Course> {
        let (anchor, step, turn) = (Anchor { height: number(b)?, time: number(b)? }, number(b)?, number(b)?);
        let mined = (number(b)?, take(b)?);
        let (draw, voters, drawn) = (Draw::get(b)?, Voters::get(b)?, listed(b, read_drawn)?);
        let links = listed(b, read_chains)?;
        let (begun, known) = (listed(b, number)?, Known::default());
        Some(Course { anchor, step, turn, mined, begun, draw, voters, drawn, links, known })
    }
}

impl Before {
    /// What a block changed as bytes, for whoever keeps it.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut b = Vec::new();
        numbers(&mut b, &[self.step, self.turn, self.mined.0]);
        b.extend(self.mined.1);
        list(&mut b, &self.gone, |b, first| numbers(b, &[*first]));
        list(&mut b, &self.settled, |b, (draw, voters)| {
            draw.put(b);
            voters.put(b);
        });
        list(&mut b, &self.drawn, drawn);
        list(&mut b, self.links.iter().map(|(name, had)| (name, had)), chains);
        b
    }

    /// What [`Before::encode`] wrote, from the front of `b`.
    #[must_use]
    pub fn decode(b: &mut &[u8]) -> Option<Before> {
        let (step, turn, mined) = (number(b)?, number(b)?, (number(b)?, take(b)?));
        let gone = listed(b, number)?;
        let settled = maybe(b, |b| Some((Draw::get(b)?, Voters::get(b)?)))?.pop();
        let drawn = maybe(b, read_drawn)?.pop();
        Some(Before { step, turn, mined, gone, settled, drawn, links: listed(b, read_chains)? })
    }
}

fn chains(b: &mut Vec<u8>, (name, chains): (&Name, &Vec<Links>)) {
    b.extend(name);
    list(b, chains, |b, chain| chain.put(b));
}

fn read_chains(b: &mut &[u8]) -> Option<(Name, Vec<Links>)> {
    Some((take(b)?, listed(b, Links::get)?))
}

fn drawn(b: &mut Vec<u8>, (value, voters): &Drawn) {
    b.extend(value);
    relays(b, voters);
}

fn read_drawn(b: &mut &[u8]) -> Option<Drawn> {
    Some((take(b)?, read_relays(b)?))
}
