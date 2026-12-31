//! Relays' blocks in the node, once relays make them (spec: "Final blocks", "Relays make the blocks"): the block this
//! relay would propose in a turn, those the others propose as they come and what a voter goes by in them, and the links
//! of the draw. Blocks mined beside them are here too.
//!
//! How relays vote is not here: `finality` has the rules and `votes` this node's part, and what they ask of a relay's
//! block is [`Making::known`], [`Making::proposal`] and [`Making::fresh`].
//!
//! What is kept of a block that comes, and of whom. A block is taken only if it is named here ([`Making::names`]):
//! - By the relay that has the turn in a round, as `finality` has it, and by its first proposal in that round alone.
//!   Each relay has a place for [`SHARE`] of its rounds and pushes out none but its own, so none keeps another's block
//!   out. One of a round beyond the next is not asked for, nor taken, before the decision gets there: of its first two
//!   until it begins, for a good block of those is a reason to begin it ([`Voting::turn`]). One that had no place as it
//!   came has it then ([`Voting::proposals`]). So the chain comes to keep no more proposals than rounds go by.
//! - By a proof that it is final, or on the way to one: it has a place whatever else is named. So who was sent another
//!   block of a relay that proposed two in a round gets the right one, as it does if a later round has it again.
//!
//! Of one that is named:
//! - Its first message has the hash of each payment in its place ([`Made`]), and the ID a relay signed is over all of
//!   those. So it is checked whole as it comes: a false one is its sender's fault, and whichever peer a true one comes
//!   from it is the same. One is kept, with the peers that sent it, and none can put another in its place.
//! - Its payments are asked of one of those peers, and while some are to come of twice as many more after each
//!   [`AGAIN`], whatever the ones before gave: first those that owe the fewest answers, then those that had it first.
//!   So thirty peers that say they have it and give nothing hold it up for four seconds, not for one each.
//! - A node far behind asks one more at a time instead, after twice as long each time: it is short of many blocks at
//!   once, and no round waits for it.
//! - Who has a block always answers, were it with nothing, so silence is a fault: a peer is blamed if it owes an answer
//!   for [`LATE`], or leaves with one owed, which another is asked for at once.
//! - What a peer asks for is counted by the size of the block ([`GIVEN`]). Past that it is told that nothing is here.

use crate::behind::Behind;
use crate::finals::names;
use crate::votes::Voting;
use crate::{BROKEN, FORGED, Node, counts, lock, random};
use chain::Header;
use coinbase::Miner;
use finality::Decision;
use forks::{Forks, Refused};
use hash::Digest;
use keys::node_name;
use mempool::Room;
use money::RELAYS_FROM;
use peer::{Made, Message, Peer, Vote};
use state::{Block, Machine, Reject, Report, State, Wrong};
use std::cmp::Reverse;
use std::collections::{BTreeSet, HashMap, VecDeque};
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use turns::{AHEAD, Kind, Link, TURN};
use tx::{Proved, Tx};

/// The waits of a round as `votes` has them, by which rounds that ended without a block are counted.
const PROPOSAL: Duration = Duration::from_millis(if cfg!(test) { 400 } else { 4_000 });
const VOTE: Duration = Duration::from_millis(if cfg!(test) { 200 } else { 2_000 });
const MORE: Duration = Duration::from_millis(if cfg!(test) { 200 } else { 2_000 });
const LONGEST: Duration = Duration::from_secs(if cfg!(test) { 6 } else { 60 });
/// A voter refuses a block for a payment it leaves out only while the decisions of the last `WINDOW` seconds took less
/// than `BUDGET` more than a round and a turn each, whoever caused it. Provisional.
const WINDOW: u64 = 60 * TURN;
const BUDGET: Duration = Duration::from_secs(if cfg!(test) { 3 } else { 30 });
/// The time of a decision that is not counted as lost, a turn: until then no relay's block could be there, and a vote
/// may have had the rounds begin at once. In tests as much shorter as the waits.
const FREE: Duration = Duration::from_secs(if cfg!(test) { 1 } else { TURN });
/// How long all have known of a payment that a block should have. Provisional.
const KNOWN: Duration = Duration::from_secs(2 * TURN);
/// How long before its relay's turn to show a place's link is over a voter takes a block without it: the clock of who
/// made the block may be so far ahead, 3 seconds, or as much of a turn on the test network.
const EARLIER: Duration = Duration::from_millis(100 * AHEAD * TURN);
/// Between two asks for a block that was named and has not come, or for its payments, each of other peers.
const AGAIN: Duration = Duration::from_millis(if cfg!(test) { 200 } else { 1_000 });
/// How long a peer may owe the payments it was asked for, and the points it is blamed with after that.
const LATE: Duration = Duration::from_secs(if cfg!(test) { 2 } else { 30 });
const SILENT: u64 = 25;
/// The most megabytes of relays' blocks that one address is given of in a minute, a question counting as one more: over
/// ten times what a node needs that has nothing of the blocks of full steps. Provisional.
const GIVEN: u32 = 600;
/// The most blocks that are here in part or wait for a mined one, and the most whole ones kept for peers that ask: more
/// than honest relays propose in one decision.
const COMING: usize = 4;
/// The most rounds of one relay by which blocks are named: the one that runs or is next, and one before it.
const SHARE: usize = 2;
/// The most payments remembered that were a reason to refuse a block.
const REASONS: usize = 65_536;
/// How many places before its own a link may come: from a node with the final block before that place.
const EARLY: u64 = 2;

/// What tells one mined block with payments from another while it is mined: the mined block before it, the final one it
/// names and the state it is on, its step, its payments' IDs, its reports and its wrongs.
pub(crate) type Tried = ([Digest; 3], u64, Vec<Digest>, Vec<Report>, Vec<Wrong>);

/// What this node knows of the relays' blocks in the decision that runs.
#[derive(Default)]
pub(crate) struct Making {
    /// The number of the final block it comes after.
    number: u64,
    /// The round of it that runs.
    round: u32,
    /// The blocks named in it by a relay's proposal, or by a proof.
    named: Vec<Named>,
    /// The last that came whole or were made here.
    whole: VecDeque<Arc<Block>>,
    /// The peers asked for payments of a block that have not answered, and since when.
    owed: Vec<(SocketAddr, Digest, Instant)>,
    /// What a voter goes by in those checked here: none for one that breaks a rule.
    facts: HashMap<Digest, Option<Facts>>,
    /// The block this relay would propose, and the last turn it made one for.
    own: Option<Block>,
    tried: u64,
    place: Option<Place>,
    /// Links for places that are not open here yet, one a place, and who sent it.
    early: Vec<(SocketAddr, u64, Link)>,
    /// The payments that were a reason to refuse a block, each with the number of its one decision.
    reasons: HashMap<Digest, u64>,
    /// How much longer than a round and a turn each the last decisions took.
    lost: Duration,
    /// The way to the network's last final block, while this node is far behind it.
    pub behind: Option<Behind>,
}

/// A block a relay proposed, or that is shown to be final.
struct Named {
    id: Digest,
    /// The rounds it was proposed in, each with the relay that had the turn.
    rounds: Vec<([u8; 32], u32)>,
    /// Whether a proof names it.
    proven: bool,
    /// Whether it is asked for without its payments' proofs ([`Behind::is_old`]).
    old: bool,
    /// Since when it is named, until its lack is said in the log.
    since: Option<Instant>,
    from: Option<SocketAddr>,
    /// When it or what it lacks is asked for next, and how many times that was.
    at: Instant,
    times: u32,
    /// How many peers were asked for the block itself.
    asked: usize,
    got: Option<Got>,
}

/// What is here of a block that was named, until it is judged.
enum Got {
    /// All but some of its payments.
    Part(Box<Coming>),
    /// All of it, and it is being checked.
    Whole,
    /// All of it, but not yet a block it names. It came from that peer.
    Waits(Arc<Block>, Option<SocketAddr>),
}

/// A block that has come but for some of its payments.
struct Coming {
    block: Block,
    /// What stands for each in the block's root (`state::leaf`), and those that are here.
    txs: Vec<(Digest, Option<Box<Tx>>)>,
    /// The peers that say they have it, in the order they came with it.
    from: Vec<SocketAddr>,
}

/// What a voter goes by in a block that follows every rule.
struct Facts {
    /// The place it settles by no link.
    unlinked: Option<u64>,
    /// The payments it leaves out and should carry ([`mempool::Mempool::left_out`]).
    left: Vec<Digest>,
    /// The round it was made for.
    round: u32,
}

/// The first place of the draw that no block has settled, since it is open here.
struct Place {
    number: u64,
    opened: Instant,
    /// Whether its relay has a link for it, and that link once it is shown.
    linked: bool,
    link: Option<Link>,
    /// Whether this relay has looked whether it is its own, and whether it is and its link was not hashed yet then.
    looked: bool,
    hashes: bool,
}

impl Place {
    /// Whether a block may settle it by no link: its relay has none, or has not shown it for a whole turn, less what is
    /// `early`.
    fn passed(&self, early: Duration) -> bool {
        self.link.is_none() && (!self.linked || self.opened.elapsed() + early >= Duration::from_secs(TURN))
    }
}

impl Coming {
    /// The places of the payments that are to come, as many as one message asks for.
    fn lacks(&self) -> Vec<u32> {
        let lacks = (0..).zip(&self.txs).filter(|(_, (_, tx))| tx.is_none()).map(|(at, _)| at);
        lacks.take(peer::PLACES).collect()
    }

    /// The block, once every payment is here.
    fn whole(self) -> Block {
        Block { txs: self.txs.into_iter().filter_map(|(_, tx)| tx.map(|tx| *tx)).collect(), ..self.block }
    }
}

impl Named {
    /// The last round it was proposed in.
    fn last(&self) -> Option<u32> {
        self.rounds.iter().map(|(_, round)| *round).max()
    }

    /// Whether it may be asked for and taken in `round`: a proof names it, or a round no later than the next.
    fn due(&self, round: u32) -> bool {
        self.proven || self.rounds.iter().any(|(_, of)| *of <= round.saturating_add(1))
    }

    fn coming(&mut self) -> Option<&mut Coming> {
        if let Some(Got::Part(coming)) = &mut self.got { Some(coming) } else { None }
    }

    /// Whom to ask next, `most` of them, and for what: for the payments it lacks those that have it, or if none is left
    /// for the block itself the peer that named it and then each of `peers` in turn. `owed` is who has not answered
    /// yet, for any block.
    fn asks(
        &mut self,
        owed: &mut Vec<(SocketAddr, Digest, Instant)>,
        peers: &[SocketAddr],
        mut most: usize,
    ) -> Vec<(SocketAddr, Message)> {
        let id = self.id;
        if let Some(coming) = self.coming() {
            let asked = |peer: &SocketAddr| owed.iter().any(|(by, of, _)| by == peer && *of == id);
            let mut free: Vec<_> = coming.from.iter().copied().filter(|peer| !asked(peer)).collect();
            free.sort_by_key(|peer| owed.iter().filter(|(by, ..)| by == peer).count());
            free.truncate(most);
            if !free.is_empty() {
                owed.extend(free.iter().map(|peer| (*peer, id, Instant::now())));
                let lacks = coming.lacks();
                return free.into_iter().map(|peer| (peer, Message::GetPayments(id, lacks.clone()))).collect();
            }
            most = 1;
        }
        let mut turn = || {
            let first = self.from.filter(|_| self.asked == 0);
            let to = first.or_else(|| peers.get(self.asked % peers.len().max(1)).copied());
            self.asked += 1;
            to.map(|to| (to, if self.old { Message::GetLight(id) } else { Message::GetMade(id) }))
        };
        (0..most.min(peers.len().max(1))).filter_map(|_| turn()).collect()
    }

    /// Asks once more, its time having come: twice as many as the time before, or, for the payments of one of many
    /// blocks that a node `far` behind is short of, one more after twice the wait.
    fn again(
        &mut self,
        owed: &mut Vec<(SocketAddr, Digest, Instant)>,
        peers: &[SocketAddr],
        far: bool,
    ) -> Vec<(SocketAddr, Message)> {
        let times = self.times.min(5);
        let (most, wait) = if far && self.coming().is_some() { (1, 1 << times) } else { (1 << times, 1) };
        (self.at, self.times) = (Instant::now() + AGAIN * wait, times + 1);
        self.asks(owed, peers, most)
    }
}

impl Making {
    /// The decision after the `number`th block begins, the ones before it having `lost` so much.
    pub fn begins(&mut self, number: u64, lost: Duration) {
        (self.number, self.round, self.lost, self.own, self.tried) = (number, 0, lost, None, 0);
        self.facts = HashMap::new();
        // What was asked for on the way to a final block far ahead still comes.
        self.named.iter_mut().for_each(|named| named.rounds.clear());
        self.proves(None, None);
    }

    /// Notes where the decision of `votes` has got to, by what the peer at `from` said if one did, and the blocks
    /// proposed in its round and the next. One may have had no place as it came, while this node was behind and others
    /// of that relay had theirs.
    pub fn follows(&mut self, from: Option<SocketAddr>, votes: &Voting) {
        self.round = votes.decision().map_or(0, Decision::round);
        let due = self.round..=self.round.saturating_add(1);
        for vote in votes.proposals().filter(|vote| due.contains(&vote.message.round)) {
            self.notes(vote, from, votes);
        }
    }

    /// Notes what `vote`, one of the decision of `votes`, says of blocks. It came from the peer at `from`.
    pub fn hears(&mut self, vote: &Vote, from: Option<SocketAddr>, votes: &Voting) {
        self.follows(from, votes);
        self.notes(vote, from, votes);
    }

    /// Notes the block that `vote` proposes, if its relay has the turn in the vote's round, and named none in that
    /// before. The peer at `from` is asked for it first.
    fn notes(&mut self, vote: &Vote, from: Option<SocketAddr>, votes: &Voting) {
        let (relay, round) = (vote.relay, vote.message.round);
        let finality::Said::Proposal(id, _) = vote.message.said else { return };
        let of = self.named.iter().flat_map(|named| &named.rounds).filter(|(by, _)| *by == relay);
        let mut rounds: Vec<u32> = of.map(|(_, round)| *round).collect();
        if votes.turn(round) != Some(relay) || rounds.contains(&round) {
            return;
        }
        rounds.push(round);
        // Those gone by make way first, the earliest before the others, and then the one furthest off. So no round is
        // forgotten while an earlier one is kept, and a second proposal in it is known for one.
        let goes = |of: &u32| if *of < self.round { (true, u32::MAX - of) } else { (false, *of) };
        if let Some(gone) = rounds.iter().copied().max_by_key(goes).filter(|_| rounds.len() > SHARE) {
            if gone == round {
                return;
            }
            self.named.iter_mut().for_each(|named| named.rounds.retain(|of| *of != (relay, gone)));
        }
        self.names(id, from, AGAIN).rounds.push((relay, round));
        self.tidies();
    }

    /// Notes the block that a proof shows to be `final`, if one does, and those next on the way to one, which the peer
    /// at `from` is asked for first.
    pub fn proves(&mut self, last: Option<Digest>, from: Option<SocketAddr>) {
        let way = self.behind.as_ref().map_or_else(Vec::new, Behind::oldest);
        self.named.iter_mut().for_each(|named| named.proven = false);
        for id in way.into_iter().chain(last) {
            let old = self.behind.as_ref().is_some_and(|behind| behind.is_old(&id));
            let named = self.names(id, from, Duration::ZERO);
            (named.proven, named.old) = (true, old);
        }
        self.tidies();
    }

    /// The block `id` among those named, to be asked for if it does not come within `wait`.
    fn names(&mut self, id: Digest, from: Option<SocketAddr>, wait: Duration) -> &mut Named {
        let at = self.named.iter().position(|named| named.id == id).unwrap_or(self.named.len());
        if at == self.named.len() {
            let at = Instant::now() + wait;
            let (proven, old, since) = (false, false, Some(Instant::now()));
            let (rounds, times, asked, got) = (vec![], 0, 0, None);
            self.named.push(Named { id, rounds, proven, old, since, from, at, times, asked, got });
        }
        &mut self.named[at]
    }

    /// Lets go of what nothing names any more, and of all but `COMING` of the blocks that are here in part or wait,
    /// those of the earliest rounds first, but of none that a proof names.
    fn tidies(&mut self) {
        self.named.retain(|named| named.proven || !named.rounds.is_empty());
        let mut kept: Vec<_> = self.named.iter_mut().filter(|named| !named.proven).collect();
        kept.retain(|named| matches!(named.got, Some(Got::Part(_) | Got::Waits(..))));
        kept.sort_by_key(|named| Reverse(named.last()));
        for named in kept.into_iter().skip(COMING) {
            named.got = None;
        }
    }

    /// The block `id` if it is due and may still be to come.
    fn lacks(&mut self, id: &Digest) -> Option<&mut Named> {
        let (judged, round) = (self.facts.contains_key(id), self.round);
        self.named.iter_mut().find(|named| named.id == *id && named.due(round) && !judged)
    }

    /// Keeps a whole `block` for the peers that ask for it.
    fn holds(&mut self, block: &Arc<Block>) {
        self.whole.push_back(block.clone());
        if self.whole.len() > COMING {
            self.whole.pop_front();
        }
    }

    /// Whether a voter knows what to think of the relay's block `id`.
    pub fn known(&self, id: &Digest) -> bool {
        self.facts.contains_key(id) || self.owns(id)
    }

    fn owns(&self, id: &Digest) -> bool {
        self.own.as_ref().is_some_and(|own| own.header.id() == *id)
    }

    /// Has the place that is open be open for so long.
    #[cfg(all(test, feature = "relay-blocks"))]
    pub fn waited(&mut self, time: Duration) {
        self.place.as_mut().unwrap().opened = Instant::now().checked_sub(time).unwrap();
    }

    /// The block this relay would propose on the last final block of `forks` in this `round`, which it names from then
    /// on, by its clock `now`.
    pub fn proposal(&mut self, forks: &Forks, now: u64, round: u32) -> Option<Digest> {
        let last = forks.last()?.at.1;
        let on = |own: &&mut Block| own.header.prev == last && turns::timely(own.header.time, now);
        let own = self.own.as_mut().filter(on)?;
        own.names(round);
        Some(own.header.id())
    }

    /// Whether this voter would have the relay's block `id`, proposed in this `round` (spec: "Relays make the blocks").
    /// One that leaves out a payment all know of is refused for it in one decision, and not at all once the last ones
    /// took too long.
    pub fn fresh(&mut self, id: &Digest, forks: &Forks, now: u64, round: u32) -> bool {
        if self.owns(id) {
            return self.proposal(forks, now, round) == Some(*id);
        }
        let (Some(Some(facts)), Some(header)) = (self.facts.get(id), forks.header(id)) else { return false };
        let place = |of: u64| self.place.as_ref().filter(|at| at.number == of);
        let linked = facts.unlinked.is_none_or(|of| place(of).is_some_and(|at| at.passed(EARLIER)));
        let fits = forks.good(id) && turns::timely(header.time, now) && forks.ripe(id);
        if facts.round != round || !linked || !fits {
            return false;
        }
        let left = facts.left.clone();
        !self.refuses(left, round)
    }

    /// Whether this voter refuses a block proposed in this `round` for what it leaves out, which is noted then: not for
    /// a payment that was a reason in another decision, nor once the last ones took too long.
    fn refuses(&mut self, mut left: Vec<Digest>, round: u32) -> bool {
        left.retain(|id| self.reasons.get(id).is_none_or(|of| *of == self.number));
        if left.is_empty() || self.lost + lost(round) >= BUDGET {
            return false;
        }
        while self.reasons.len() + left.len() > REASONS
            && let Some(oldest) = self.reasons.values().min().copied().filter(|oldest| *oldest < self.number)
        {
            self.reasons.retain(|_, of| *of > oldest);
        }
        // One that cannot be noted is no reason, or it would be one again in the next decision.
        left.retain(|id| {
            let noted = self.reasons.contains_key(id) || self.reasons.len() < REASONS;
            noted.then(|| self.reasons.insert(*id, self.number)).is_some()
        });
        !left.is_empty()
    }
}

/// What a decision lost before its `round`, but for [`FREE`]. By the round alone, and by no clock of this node's: so
/// all who have the same final blocks count alike.
fn lost(round: u32) -> Duration {
    waits(round).saturating_sub(FREE)
}

/// How long the rounds before `round` took, all of their waits over.
fn waits(round: u32) -> Duration {
    let wait = |first: Duration, round: u32| (first + MORE * round).min(LONGEST);
    // Past the longest wait the count is over any limit.
    (0..round.min(64)).map(|round| wait(PROPOSAL, round) + 2 * wait(VOTE, round)).sum()
}

/// How much longer than a round and a turn each the decisions took whose blocks are of the last `WINDOW` seconds before
/// the last final one, by the rounds their proofs say (`round`). One of a relay's block whose proof this node does not
/// have, as after it caught up, took nobody knows how long: it counts as `BUDGET`.
pub(crate) fn lately(forks: &Forks, round: impl Fn(&Digest) -> Option<u32>) -> Duration {
    let Some((number, id)) = forks.last().map(|last| last.at) else { return Duration::ZERO };
    let since = forks.header(&id).map_or(0, |last| last.time.saturating_sub(WINDOW));
    let ids = (0..=number).rev().map_while(|number| forks.at(usize::try_from(number).ok()?));
    let recent = ids.take_while(|id| forks.header(id).is_some_and(|header| header.time >= since));
    let took = |id: Digest| match round(&id) {
        Some(round) => lost(round),
        None if forks.header(&id).is_some_and(|header| header.difficulty == 0) => BUDGET,
        None => Duration::ZERO,
    };
    recent.map(took).sum()
}

/// What a relay's block is to hold.
#[derive(Clone, Copy, PartialEq)]
enum Fill {
    /// One payment too large for the turns' room, which only a turn that is [`turns::wide`] takes: small ones have
    /// every other turn.
    Lone,
    /// Those that pay most in the turns' room.
    Best,
    /// Nothing.
    Bare,
}

/// What stands for `tx` in a block's root ([`state::leaf`]), if all of it is here: none that lacks its proof or its
/// signatures may pass for the whole one.
fn leaf(tx: &Tx) -> Option<Digest> {
    tx.whole().then(|| state::leaf(tx))
}

/// The same block again, for a message.
fn again(block: &Block) -> Option<Block> {
    Block::decode(&block.encode())
}

impl<W: Fn(&[u8; 32], &[u8]) -> [u8; 32] + Sync, P: Fn(Proved<'_>) -> bool + Sync> Node<W, P> {
    /// What the clock brings, some times a second before the votes' turn: the place that is open, the blocks that were
    /// named and have not come, and this relay's own.
    pub(crate) fn makes(&self) {
        if RELAYS_FROM == u64::MAX {
            return;
        }
        self.there();
        self.places();
        self.catches_up();
        self.asks_for();
        self.candidate();
    }

    /// Notes that this node has a peer, if it has, and lets the proofs go that are kept for long enough.
    fn there(&self) {
        let (now, mut forks) = (self.now(), self.chain());
        if let Err(e) = forks.lets_go(now) {
            eprintln!("old proofs of payments were not deleted: {e}");
        }
        let last = forks.last().and_then(|last| forks.header(&last.at.1)).map_or(0, |h| h.time);
        drop(forks);
        if !self.voters().is_empty() {
            lock(&self.away).here(now, last);
        }
    }

    /// Takes from the peer at `at` a relay's block without its payments' proofs, if it was asked for so.
    ///
    /// # Errors
    /// If it is not what its header says: no honest node passes one on.
    pub(crate) fn light(&self, at: SocketAddr, block: Block) -> io::Result<()> {
        let id = block.header.id();
        let asked = |named: &&mut Named| named.old && named.got.is_none();
        // With a merge in the place of its proofs it is of no use here: another peer has it without.
        if !block.merge.is_empty() || lock(&self.making).lacks(&id).is_none_or(|named| !asked(&named)) {
            return Ok(());
        }
        if !block.rooted() {
            return Err(self.blame(at, BROKEN));
        }
        if let Some(named) = lock(&self.making).lacks(&id).filter(asked) {
            named.got = Some(Got::Waits(Arc::new(block), Some(at)));
        }
        self.asks_for();
        Ok(())
    }

    /// Takes from the peer at `at` what it says of relays' blocks.
    ///
    /// # Errors
    /// If no honest node says it.
    pub(crate) fn made_said(&self, at: SocketAddr, peer: &mut Peer, message: Message) -> io::Result<()> {
        let answer = match message {
            Message::Made(made) => self.made(at, *made).map(|()| None)?,
            Message::Payments(id, txs) => self.paid(at, &id, txs).map(|()| None)?,
            Message::Place(place, link) => self.shows(Some(at), place, &link).map(|()| None)?,
            Message::Ran(headers) => {
                self.ran(at, &headers);
                None
            }
            Message::GetMade(id) => {
                let block = self.given(at, &id);
                block.and_then(|block| again(&block)).map(|block| Message::Made(Box::new(Made::of(block))))
            }
            Message::GetPayments(id, places) => {
                let block = self.given(at, &id);
                let txs = block.iter().flat_map(|block| &block.txs);
                let (mut asked, mut room) = (places.into_iter().peekable(), link::MOST - 65);
                let mut fits = |tx: &Tx| {
                    let left = room.checked_sub(4 + tx.encode().len());
                    room = left.unwrap_or(0);
                    left.is_some()
                };
                let picked = (0..).zip(txs).filter(|(at, _)| asked.next_if_eq(at).is_some()).map(|(_, tx)| tx);
                let picked = picked.take_while(|tx| fits(tx)).filter_map(|tx| Tx::decode(&tx.encode()));
                // Always answered: who has the block and is silent is at fault.
                Some(Message::Payments(id, picked.collect()))
            }
            _ => None,
        };
        if let Some(answer) = answer {
            self.send(|to| *to == at, &answer.encode());
        }
        self.resumes(at, peer);
        Ok(())
    }

    /// The relay's block `id` for the peer at `at`, which asks for some of it, while its address is within [`GIVEN`]:
    /// whatever it asks for, all of the block may have to be read for it.
    fn given(&self, at: SocketAddr, id: &Digest) -> Option<Arc<Block>> {
        let within = |cost| counts(&self.given, at, cost, GIVEN);
        let block = within(1).then(|| self.whole(id))??;
        let size = u32::try_from(block.encode().len() / 1_000_000).unwrap_or(GIVEN);
        within(size).then_some(block)
    }

    /// The relay's block `id` for a peer that asks: one that came whole here, one on the last final block or a final one,
    /// if its proofs are here still.
    fn whole(&self, id: &Digest) -> Option<Arc<Block>> {
        let kept = lock(&self.making).whole.iter().find(|block| block.header.id() == *id).cloned();
        kept.or_else(|| {
            let forks = self.chain();
            let (last, header) = (forks.last()?.at.1, forks.header(id)?);
            let given = header.difficulty == 0 && (header.prev == last || forks.is_final(id));
            forks.block(id).filter(|_| given).map(Arc::new)
        })
    }

    /// Asks the `peer` at `at` for the rest of its mined chain, once the final block that waited for is known here.
    pub(crate) fn resumes(&self, at: SocketAddr, peer: &mut Peer) {
        if peer.waits()
            && let Some(asks) = peer.resumes(&self.chain())
        {
            self.send(|to| *to == at, &asks.encode());
        }
    }

    /// The peers that speak of votes.
    pub(crate) fn voters(&self) -> Vec<SocketAddr> {
        lock(&self.voting).iter().map(|(peer, _)| *peer).collect()
    }

    /// Sends `message` to every peer that speaks of votes but the one at `from`.
    pub(crate) fn says(&self, from: Option<SocketAddr>, message: &Message) {
        let reads = self.voters();
        self.send(|to| Some(*to) != from && reads.contains(to), &message.encode());
    }

    /// Notes the block of a proof that the peer at `at` brought, if it is not here: a relay's is asked for by name.
    pub(crate) fn wants(&self, at: SocketAddr) {
        let forks = self.chain();
        if let Some(id) = forks.wanted().filter(|_| forks.state().course().is_some()) {
            lock(&self.making).proves(Some(id), Some(at));
        }
    }

    /// Notes which place is open. If it is this relay's, its link is made and shown, and one that came early is taken.
    fn places(&self) {
        let (me, forks) = (node_name(self.identity.key()), self.chain());
        self.counts(&forks);
        let Some(course) = forks.state().course() else {
            // Hashed from the block on that brings its word, that of the bond the course begins with: all of it takes a
            // slow machine longer than there is from the last mined block to the end of the first place.
            let own = forks.state().bonds().iter().filter(|(_, held)| held.live() && held.name == me).last();
            let word = own.and_then(|(_, held)| held.links.map(|_| held.top.1));
            self.links.makes(&self.identity, word.as_slice());
            return;
        };
        self.links.makes(&self.identity, &course.words(&me));
        let Some((place, by)) = course.open(self.now()) else { return };
        let mut making = lock(&self.making);
        if making.place.as_ref().is_none_or(|at| at.number != place) {
            let linked = by.is_some_and(|name| course.down(&name, place).is_some());
            let opened = Instant::now();
            making.place = Some(Place { number: place, opened, linked, link: None, looked: false, hashes: false });
        }
        let early: Vec<_> = making.early.extract_if(.., |(_, of, _)| *of <= place).collect();
        let looks = |at: &mut Place| (!std::mem::replace(&mut at.looked, true), std::mem::take(&mut at.hashes));
        let (first, again) = making.place.as_mut().map_or_default(looks);
        drop(making);
        let word = by.filter(|by| (first || again) && *by == me).and_then(|_| course.until(&me, place));
        let own = word.map(|word| (word, course.down(&me, place)));
        drop(forks);
        for (from, of, link) in early {
            // Checked as it came.
            let _ = self.shows(Some(from), of, &link);
        }
        if own.is_some_and(|own| self.own(place, own, first))
            && let Some(at) = lock(&self.making).place.as_mut().filter(|at| at.number == place)
        {
            at.hashes = true;
        }
    }

    /// Takes the `link` that the peer at `from`, or this relay if none, shows for `place`, and tells the others if it
    /// is that place's. One for a place that is not open here yet waits.
    ///
    /// # Errors
    /// If it is not the place's: no honest node passes one on.
    pub(crate) fn shows(&self, from: Option<SocketAddr>, place: u64, link: &Link) -> io::Result<()> {
        let forks = self.chain();
        let Some(course) = forks.state().course() else { return Ok(()) };
        let (next, due) = (course.draw().place(), course.anchor().due(place));
        let making = lock(&self.making);
        let has = |making: &Making| {
            let open = making.place.as_ref().is_some_and(|at| at.number == place && at.link.is_some());
            open || making.early.iter().any(|(_, of, _)| *of == place)
        };
        if has(&making) || !(next..=next + EARLY).contains(&place) {
            return Ok(());
        }
        drop(making);
        let early = place > next || self.now().saturating_add(AHEAD) < due;
        // With the chain let go, and one that is early too: it may be `turns::SILENT` hashes, and the node's own thread
        // has none to spare for each peer's.
        let course = course.clone();
        drop(forks);
        if !course.fits(place, link) {
            return from.map_or(Ok(()), |from| Err(self.blame(from, FORGED)));
        }
        let mut making = lock(&self.making);
        if early {
            let new = from.filter(|_| !has(&making));
            making.early.extend(new.map(|from| (from, place, *link)));
            return Ok(());
        }
        let opened = making.place.as_ref().filter(|at| at.number == place).map_or_else(Instant::now, |at| at.opened);
        let shown = Some(*link);
        making.place = Some(Place { number: place, opened, linked: true, link: shown, looked: true, hashes: false });
        drop(making);
        self.says(from, &Message::Place(place, Box::new(*link)));
        Ok(())
    }

    /// Notes that the link to the peer at `at` has ended. What it was asked for is asked of others at the next turn,
    /// and it is blamed as if it had said nothing: to come, be asked and leave would else hold a block up for nothing.
    pub(crate) fn gone(&self, at: SocketAddr) {
        let mut making = lock(&self.making);
        let Making { named, owed, .. } = &mut *making;
        let left: Vec<Digest> = owed.extract_if(.., |(by, ..)| *by == at).map(|(_, id, _)| id).collect();
        for named in named {
            if let Some(coming) = named.coming() {
                coming.from.retain(|peer| *peer != at);
            }
            if left.contains(&named.id) {
                named.at = Instant::now();
            }
        }
        drop(making);
        if !left.is_empty() {
            drop(self.blame(at, SILENT));
        }
    }

    /// Goes on with the blocks that waited for a mined one, and asks for those that were named and have not come: first
    /// the peer that named one, then the others in turn.
    fn asks_for(&self) {
        let peers = self.voters();
        let forks = self.chain();
        if forks.state().course().is_none() {
            return;
        }
        let last = forks.last().map(|last| last.at.1);
        let mut making = lock(&self.making);
        // One that the votes made final here before it came is asked for like one of a proof that a peer brought.
        let wanted = forks.wanted().filter(|id| making.named.iter().all(|named| named.id != *id || !named.proven));
        if wanted.is_some() {
            making.proves(wanted, None);
        }
        let Making { named, owed, facts, round, behind, .. } = &mut *making;
        // Once a peer, whatever it owes: one that is slow may be asked for many blocks at a time.
        let late: BTreeSet<_> = owed.extract_if(.., |(.., since)| since.elapsed() >= LATE).map(|(by, ..)| by).collect();
        let here = |id: &Digest| forks.header(id).is_some();
        let (mut ready, mut asks) = (vec![], vec![]);
        for named in named.iter_mut().filter(|named| named.due(*round) && !facts.contains_key(&named.id)) {
            match &named.got {
                Some(Got::Whole) => {}
                Some(Got::Waits(block, from)) => {
                    let goes_on = here(&block.header.last) && here(&block.header.prev);
                    ready.extend(goes_on.then(|| (block.clone(), *from)));
                }
                _ => {
                    if let Some(header) = forks.header(&named.id) {
                        // It was here when the node started: what a voter goes by is found again.
                        let again = header.difficulty == 0 && Some(header.prev) == last;
                        ready.extend(forks.block(&named.id).filter(|_| again).map(|block| (Arc::new(block), None)));
                    } else if named.at <= Instant::now() {
                        let lacks = |since: &mut Instant| since.elapsed() >= Duration::from_secs(60);
                        if named.proven && named.since.take_if(lacks).is_some() {
                            eprintln!(
                                "the final block {} has not come with the proofs of its payments: this node goes on \
                                 asking and takes it no other way",
                                crate::hex(&named.id)
                            );
                        }
                        asks.extend(named.again(owed, &peers, behind.is_some()));
                    }
                }
            }
        }
        drop((making, forks));
        for by in late.into_iter().filter(|by| peers.contains(by)) {
            drop(self.blame(by, SILENT));
            if let Some(link) = self.link(by).filter(|_| self.banned(by)) {
                link.end();
            }
        }
        for (to, ask) in asks {
            self.send(|peer| *peer == to, &ask.encode());
        }
        for (block, from) in ready {
            self.comes(&block, from);
        }
    }

    /// Takes a relay's block from the peer at `at`, if one was named by that ID: with the payments that wait here, and
    /// the others are asked for. Of one that is here in part the peer is noted as another that has it, after the
    /// others.
    ///
    /// # Errors
    /// If it is not what its header says: no honest node passes one on.
    fn made(&self, at: SocketAddr, made: Made) -> io::Result<()> {
        let id = made.block.header.id();
        self.dated(&id, made.block.header.time);
        // What this says that is new: nothing of a block that is not named, is here or was judged.
        let new = lock(&self.making).lacks(&id).is_some_and(|named| match &named.got {
            None => true,
            Some(Got::Part(coming)) => !coming.from.contains(&at),
            Some(_) => false,
        });
        if !new {
            return Ok(());
        }
        if !made.rooted() {
            return Err(self.blame(at, BROKEN));
        }
        let part = |making: &mut Making| match making.lacks(&id) {
            Some(Named { got: Some(Got::Part(coming)), .. }) => {
                coming.from.push(at);
                false
            }
            named => named.is_some_and(|named| named.got.is_none()),
        };
        if !part(&mut lock(&self.making)) {
            return Ok(());
        }
        let pool = lock(&self.pool);
        let held: Vec<_> = made.txs.iter().map(|(id, _)| pool.held(id).map(|(tx, _)| Box::new(tx))).collect();
        drop(pool);
        // This node's own copy of one may have other proofs or signatures.
        let same = |((_, of), tx): (&(_, Digest), Option<Box<Tx>>)| (*of, tx.filter(|tx| leaf(tx) == Some(*of)));
        let txs = made.txs.iter().zip(held).map(same).collect();
        let mut making = lock(&self.making);
        if part(&mut making)
            && let Some(named) = making.lacks(&id)
        {
            named.got = Some(Got::Part(Box::new(Coming { block: made.block, txs, from: vec![at] })));
            named.times = 0;
            making.tidies();
        }
        drop(making);
        self.fills(&id, at);
        Ok(())
    }

    /// Takes the payments of the block `id` that the peer at `at` was asked for. One that has none of them is not asked
    /// again.
    ///
    /// # Errors
    /// If one is not of that block, or not whole.
    fn paid(&self, at: SocketAddr, id: &Digest, txs: Vec<Tx>) -> io::Result<()> {
        let mut making = lock(&self.making);
        let asked = making.owed.iter().position(|(by, of, _)| *by == at && of == id);
        let asked = asked.map(|asked| making.owed.swap_remove(asked));
        drop(making);
        if asked.is_none() {
            return Ok(());
        }
        let txs: Vec<(Option<Digest>, Tx)> = txs.into_iter().map(|tx| (leaf(&tx), tx)).collect();
        let mut making = lock(&self.making);
        let Some(coming) = making.lacks(id).and_then(Named::coming) else { return Ok(()) };
        if txs.is_empty() {
            coming.from.retain(|peer| *peer != at);
        }
        let mut places = coming.txs.iter_mut();
        for (leaf, tx) in txs {
            let Some((_, held)) = places.find(|(of, _)| Some(*of) == leaf) else {
                coming.from.retain(|peer| *peer != at);
                drop(making);
                return Err(self.blame(at, BROKEN));
            };
            held.get_or_insert_with(|| Box::new(tx));
        }
        drop(making);
        self.fills(id, at);
        Ok(())
    }

    /// Goes on with the block `id`, if it is here in part, of which the peer at `at` brought some: takes it in once it
    /// is whole, or asks for what it lacks. An answer that leaves some to come puts off no other ask.
    fn fills(&self, id: &Digest, at: SocketAddr) {
        let mut making = lock(&self.making);
        let Making { named, owed, behind, .. } = &mut *making;
        let Some(named) = named.iter_mut().find(|named| named.id == *id) else { return };
        let full = |got: &mut Got| matches!(got, Got::Part(coming) if coming.txs.iter().all(|(_, tx)| tx.is_some()));
        let Some(Got::Part(coming)) = named.got.take_if(full) else {
            let asks = match named.got {
                Some(Got::Part(_)) if named.times == 0 => named.again(owed, &[], behind.is_some()),
                Some(Got::Part(_)) => named.asks(owed, &[], 1),
                _ => vec![],
            };
            drop(making);
            for (to, ask) in asks {
                self.send(|peer| *peer == to, &ask.encode());
            }
            return;
        };
        named.got = Some(Got::Whole);
        drop(making);
        self.comes(&Arc::new(coming.whole()), Some(at));
    }

    /// Takes in a relay's `block` that was named, whole and its header's own, and has the votes go on with it. One that
    /// was proposed goes to the other peers before it is checked, for its ID is what a relay signed: if it breaks a
    /// rule that is no fault of the peer at `from`. That one is asked for the next proof if the block was the one a
    /// proof waited for.
    fn comes(&self, block: &Arc<Block>, from: Option<SocketAddr>) {
        let id = block.header.id();
        let whole = !block.txs.iter().any(Tx::pruned);
        let mut making = lock(&self.making);
        if whole {
            making.holds(block);
        }
        let mut proposed = false;
        for named in making.named.iter_mut().filter(|named| named.id == id) {
            (named.got, proposed) = (Some(Got::Whole), !named.rounds.is_empty());
        }
        drop(making);
        if let Some(copy) = again(block).filter(|_| proposed && whole) {
            self.says(from, &Message::Made(Box::new(Made::of(copy))));
        }
        let mut forks = self.chain_after(whole.then_some(&**block));
        let wanted = forks.wanted() == Some(id);
        let judged = self.judges(&mut forks, block);
        drop(forks);
        let mut making = lock(&self.making);
        for named in making.named.iter_mut().filter(|named| named.id == id) {
            named.got = (!judged).then(|| Got::Waits(block.clone(), from));
        }
        making.tidies();
        let behind = making.behind.is_some();
        drop(making);
        if !judged {
            return;
        }
        if behind {
            return self.catches_up();
        }
        let before = lock(&self.votes).after();
        self.decided();
        let after = lock(&self.votes).after();
        if let Some(from) = from.filter(|_| wanted && after != before) {
            self.send(|to| *to == from, &Message::GetFinal(after.1).encode());
        }
    }

    /// Checks a relay's `block` whole on the last final one and notes what a voter goes by in it. False if a block it
    /// names is not here yet. One that came without its payments' proofs is kept for the votes' word alone.
    fn judges(&self, forks: &mut Forks, block: &Block) -> bool {
        let (h, id) = (&block.header, block.header.id());
        let before = forks.header(&h.prev).map_or(0, |before| before.time);
        let course = forks.state().course();
        let open = course.and_then(|course| course.open(h.time)).map(|(place, _)| place);
        let mut facts = None;
        let after = |after: &State| {
            let known = Instant::now().checked_sub(KNOWN);
            let left = known.map_or_default(|by| lock(&self.pool).left_out(block, before, after, by));
            facts = Some(Facts { unlinked: open.filter(|_| block.link.is_none()), left, round: block.round });
        };
        let took = if block.txs.iter().any(Tx::pruned) {
            forks.without(block)
        } else {
            forks.proposed(block, self.now(), |asked| self.proven(asked), after)
        };
        match took {
            // One that is not on the last final block says nothing yet.
            Ok(()) if facts.is_none() => {}
            Ok(()) => _ = lock(&self.making).facts.insert(id, facts),
            Err(_) if forks.header(&h.last).is_none() || forks.header(&h.prev).is_none() => return false,
            Err(e) => {
                eprintln!("a relay's block is refused: {e:?}");
                lock(&self.making).facts.insert(id, None);
            }
        }
        true
    }

    /// If `vote` is this relay's proposal of the block it made: takes that in and gives it for the peers.
    pub(crate) fn proposes(&self, forks: &mut Forks, vote: &Vote) -> Option<Message> {
        let finality::Said::Proposal(id, None) = vote.message.said else { return None };
        let mut making = lock(&self.making);
        let own = Arc::new(making.owns(&id).then(|| making.own.take())??);
        making.holds(&own);
        drop(making);
        self.proposed(forks, id, vote.message.round);
        self.judges(forks, &own);
        again(&own).map(|own| Message::Made(Box::new(Made::of(own))))
    }

    /// Makes this relay's own block for the turn that runs, once, whether a payment waits or not. Where a place is
    /// open it settles that, by its link or because that did not come for a whole turn. One that breaks a rule for what
    /// it carries, or whose large payment the step has no more, is made again with less ([`Fill`]). None in a decision
    /// it signs nothing in ([`Node::among`]).
    fn candidate(&self) {
        let (me, now) = (node_name(self.identity.key()), self.now());
        let time = now.saturating_sub(TURN - 1).next_multiple_of(TURN);
        let mut forks = self.chain();
        let listed = |last: &&forks::Last| {
            money::relays_make(last.at.0 + 1) && last.voters.iter().any(|(name, coins)| *name == me && *coins > 0)
        };
        let Some(last) = forks.last().filter(listed).filter(|_| self.relay.is_some()).map(|last| last.at.1) else {
            return;
        };
        if !self.among(&forks) {
            return;
        }
        let Some(course) = forks.state().course().filter(|course| course.begins(time)) else { return };
        let mut making = lock(&self.making);
        if making.tried == time {
            return;
        }
        let open = course.open(time).map(|(place, _)| place);
        let link = match open.map(|open| making.place.as_ref().filter(|at| at.number == open)) {
            None => None,
            Some(Some(at)) if at.link.is_some() || at.passed(Duration::ZERO) => at.link,
            Some(_) => return,
        };
        making.tried = time;
        drop(making);
        let (Some(before), Some(mined)) = (forks.header(&last).map(|last| last.time), forks.ripest()) else { return };
        let made = |what| {
            let fill =
                |state: &mut State, machine: &Machine| self.filled(state, machine, (before, time), (mined, link), what);
            let (block, refused) = forks.makes(now, |asked| self.proven(asked), fill).unwrap_or_else(|e| {
                eprintln!("this relay's block cannot be made: {e:?}");
                None
            })?;
            if refused == Some(Refused::Fault) {
                self.failed_on(&block);
            }
            refused.is_none().then_some(block)
        };
        let own = [Fill::Lone, Fill::Best, Fill::Bare].into_iter().find_map(made);
        drop(forks);
        lock(&self.making).own = own;
    }

    /// The relay's block of this `time` on `state`, whose last block is of the time `before`, with `what` it is to
    /// hold.
    fn filled(
        &self,
        state: &mut State,
        machine: &Machine,
        (before, time): (u64, u64),
        (last, link): (Digest, Option<Link>),
        what: Fill,
    ) -> Option<Block> {
        let step = state.course()?.step(time);
        let mut block = blank(time, last);
        block.link = link;
        if what != Fill::Bare {
            (block.reports, block.wrongs) = self.carries(state, step, time);
            let (beside, hidden) = (block.encode().len() + mempool::RESULTS, self.withheld());
            let (whole, pool) = (Room::of(state, 0), lock(&self.pool));
            let (whole, turned) = (whole.beside(beside), whole.turned(before, time).beside(beside));
            let best = match what {
                Fill::Lone if turns::wide(time) => pool.lone(whole, turned, &hidden).into_iter().collect(),
                Fill::Lone => vec![],
                _ => pool.template(turned),
            };
            let told = best.into_iter().filter(|tx| !hidden.contains(&tx.id())).take(state::HELD);
            block.txs = told.filter_map(|tx| Tx::decode(&tx.encode())).collect();
        }
        // Most turns have no large payment: nothing is run for a block that would not be taken.
        if what == Fill::Lone && block.txs.is_empty() {
            return None;
        }
        let done = state.completes(&mut block, machine);
        if done == Err(Reject::Fault) {
            self.failed_on(&block);
        }
        done.ok()?;
        (what != Fill::Lone || !block.txs.is_empty()).then_some(block)
    }

    /// The next block of the mined chain of `forks` with nonce 0, paying `to` its reward, once relays make the blocks,
    /// and the RandomX key it is mined under: with nothing else in it, or with payments again if no block has become
    /// final for so long (`turns::kind`), whose fees are not the miner's.
    pub(crate) fn beside(&self, forks: &mut Forks, to: &Miner) -> io::Result<Option<(Block, [u8; 32])>> {
        let Some((prev, end)) = forks.mined_tip().and_then(|tip| Some((tip, forks.end(&tip)?))) else {
            return Ok(None);
        };
        let (time, last) = (self.now().max(end.earliest()), names(forks));
        let mut block = blank(time, last);
        let header = &mut block.header;
        (header.version, header.height, header.prev) = (state::VERSION, end.height, prev);
        header.difficulty = end.difficulty(time);
        block.coinbase = coinbase::mined(end.height, to, money::reward(end.height), *random()?);
        if turns::kind(&block.header, turns::opens(forks.header(&last).as_ref())) == Kind::Back {
            let state = forks.state();
            let step = state.course().map_or(end.height, |course| course.step(time));
            (block.reports, block.wrongs) = self.carries(state, step, time);
            let (beside, hidden) = (block.encode().len() + mempool::RESULTS, self.withheld());
            let pool = lock(&self.pool);
            let best = pool.template(Room::of(state, 0).beside(beside));
            let told = best.into_iter().filter(|tx| !hidden.contains(&tx.id()));
            block.txs = told.filter_map(|tx| Tx::decode(&tx.encode())).collect();
            drop(pool);
            if !self.holds(forks, &mut block, step) {
                (block.reports, block.wrongs, block.txs) = Default::default();
                if forks.completes(&mut block).is_err() {
                    return Ok(None);
                }
            }
        } else {
            block.header.txs = block.txs_root();
        }
        Ok(Some((block, end.key())))
    }

    /// Fills in the rest of the mined `block`, of this `step`, which carries payments on the state of `forks`, and says
    /// whether it follows every rule there: some are of the block as a whole, and it was filled before the steps up to
    /// it passed. A miner asks for its next block many times a second, so what was found of the last is kept.
    fn holds(&self, forks: &mut Forks, block: &mut Block, step: u64) -> bool {
        let (made, h) = (forks.completes(block), &block.header);
        let ids = block.txs.iter().map(Tx::id).collect();
        let of = ([h.prev, h.last, h.state], step, ids, block.reports.clone(), block.wrongs.clone());
        let known = lock(&self.tried).as_ref().filter(|(tried, _)| *tried == of).map(|(_, holds)| *holds);
        if let Some(holds) = known {
            return holds && made.is_ok();
        }
        let rules = |()| forks.tries(block, self.now(), |asked| self.proven(asked));
        let tried = made.map_err(Refused::Invalid).and_then(rules);
        // A failed read says nothing of the block: it is tried again when the next is asked for.
        if let Err(Refused::Disk(_)) = tried {
            self.unreadable(forks);
            return false;
        }
        match &tried {
            Err(Refused::Fault | Refused::Invalid(Reject::Fault)) => self.failed_on(block),
            Err(why) => eprintln!("a mined block with payments breaks a rule and is mined without them: {why:?}"),
            Ok(()) => {}
        }
        *lock(&self.tried) = Some((of, tried.is_ok()));
        tried.is_ok()
    }
}

/// A block of this `time` that names `last`, with nothing in it.
pub(crate) fn blank(time: u64, last: Digest) -> Block {
    let zero = [0; 64];
    let header = Header {
        version: state::VERSION,
        height: 0,
        prev: zero,
        time,
        difficulty: 0,
        tree: zero,
        state: zero,
        last,
        txs: zero,
        nonce: 0,
    };
    let coinbase = coinbase::pay(0, &[], [0; 32]);
    Block {
        header,
        coinbase,
        reports: vec![],
        wrongs: vec![],
        txs: vec![],
        merge: vec![],
        results: vec![],
        link: None,
        round: 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Relays with equal coins.
    const VOTERS: u64 = 15;

    /// The rounds of the decision `n` until its block has two thirds: one that leaves out a payment told to a group of
    /// the `voters` alone, as many as can hold a block up while the first `away` are away. The groups are told in turn,
    /// none if there are none. Those with an odd number judge a round later than the rest if they are `apart`.
    fn rounds(voters: &mut [Making], n: u64, (away, groups, apart): (u64, u64, bool)) -> Option<u32> {
        let size = VOTERS - away - 2 * VOTERS / 3;
        let mut payment = [0; 64];
        payment[..8].copy_from_slice(&n.to_le_bytes());
        let mut takes = |round: u32| {
            let each = (0..).zip(voters.iter_mut()).filter(|(at, _)| *at >= away);
            let taken = each.filter_map(|(at, voter)| {
                let told = groups > 0 && (at - away) / size == n % groups;
                let seen = round.saturating_sub(u32::from(apart && at % 2 == 1));
                (!told || !voter.refuses(vec![payment], seen)).then_some(())
            });
            3 * taken.count() as u64 > 2 * VOTERS && (n + u64::from(round)) % VOTERS >= away
        };
        (0..64).find(|round| takes(*round))
    }

    /// The most that the decisions of a window lose while each has such a payment, over ten windows. What the ones
    /// before a decision lost counts in it, or does not if it is not `counted`.
    fn most(attack: (u64, u64, bool), counted: bool) -> Duration {
        let mut voters: Vec<Making> = (0..VOTERS).map(|_| Making::default()).collect();
        let (window, mut ends) = (Duration::from_secs(WINDOW), vec![(Duration::ZERO, Duration::ZERO)]);
        let (mut now, mut most) = (Duration::ZERO, Duration::ZERO);
        for n in 1.. {
            let recent = ends.iter().rev().take_while(|(end, _)| *end + window >= now);
            let before = recent.map(|(_, lost)| *lost).sum();
            most = most.max(before);
            for voter in &mut voters {
                voter.begins(n, if counted { before } else { Duration::ZERO });
            }
            let round = rounds(&mut voters, n, attack).expect("the blocks go on");
            now += Duration::from_secs(TURN) + waits(round);
            ends.push((now, lost(round)));
            if now > 10 * window {
                break;
            }
        }
        most
    }

    /// A place opened here `behind` tenths of a turn after its maker's clock had it open, which has made a block
    /// without its link as soon as it may.
    #[test]
    fn a_voter_takes_a_block_without_a_place_s_link_though_its_clock_is_a_little_behind() {
        let late = |behind: u64| {
            let waited = Duration::from_millis(100 * TURN * (10 - behind));
            let opened = Instant::now().checked_sub(waited).unwrap();
            Place { number: 1, opened, linked: true, link: None, looked: true, hashes: false }
        };
        assert_eq!([0, 2, 4].map(|behind| late(behind).passed(EARLIER)), [true, true, false]);
        assert_eq!(
            [0, 2, 4].map(|behind| late(behind).passed(Duration::ZERO)),
            [true, false, false],
            "nor made earlier"
        );
        let shown = Place { link: Some([1; 64]), ..late(0) };
        assert!(!shown.passed(EARLIER), "not once it was shown");
        assert!(Place { linked: false, ..late(9) }.passed(EARLIER), "there is none to wait for");
    }

    #[test]
    fn a_payment_is_a_reason_in_one_decision_however_many_there_are() {
        let ids = |of: u8, count: usize| -> Vec<Digest> {
            let one = |n: usize| {
                let mut id = [of; 64];
                id[..8].copy_from_slice(&n.to_le_bytes());
                id
            };
            (0..count).map(one).collect()
        };
        let mut voter = Making::default();
        voter.begins(1, Duration::ZERO);
        assert!(voter.refuses(ids(1, REASONS / 2), 0));
        voter.begins(2, Duration::ZERO);
        // More than are noted: those of this decision stay, the ones before it make way, and the rest are none.
        let many = ids(2, REASONS + 1);
        assert!(voter.refuses(many.clone(), 0) && voter.reasons.len() == REASONS);
        assert!(!voter.refuses(ids(3, 1), 0), "there is no room to note it");
        assert!(voter.refuses(many.clone(), 0), "still those of this one");
        voter.begins(3, Duration::ZERO);
        assert!(!voter.refuses(many[..REASONS].to_vec(), 0), "and none of the next");
        assert!(voter.refuses(ids(3, 1), 0));
    }

    #[test]
    fn one_round_lost_in_every_decision_is_not_counted_and_ends_within_the_turn() {
        assert_eq!([1, 2, 3].map(|round| lost(round).as_millis()), [0, 1_200, 3_200], "ten times as fast as a node's");
        assert!(waits(1) < FREE, "so each block is of the turn after the last one's");
        let mut voter = Making::default();
        let refused = (1..200).all(|n: u8| {
            voter.begins(n.into(), 60 * lost(1));
            voter.refuses(vec![[n; 64]], 0)
        });
        assert!(refused, "however long it goes on");
        voter.begins(200, 3 * lost(2));
        assert!(!voter.refuses(vec![[200; 64]], 0), "two each spend it in three");
    }

    #[test]
    fn payments_told_to_a_few_voters_alone_hold_the_blocks_up_until_the_count_is_full_and_no_longer() {
        let over = (0..64).find(|round| lost(*round) >= BUDGET).unwrap();
        for (away, all) in [(0, 3), (3, 6)] {
            let calm = most((away, 0, false), true);
            for attack in [(away, 1, false), (away, all, false), (away, 1, true), (away, all, true)] {
                let slowed = most(attack, true);
                // The decision that fills it goes on for a round if voters see it apart, and for those of makers away.
                let last = lost(over + u32::from(attack.2) + u32::try_from(away).unwrap());
                assert!(slowed <= calm + BUDGET + last, "{slowed:?}, {calm:?} without it: {attack:?}");
                assert!(most(attack, false) > 2 * slowed, "what the count is for: {attack:?}");
            }
        }
    }
}
