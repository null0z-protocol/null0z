//! Whether this computer's clock is off, by the times of the blocks that the other relays propose and by what they make
//! of this relay's own (spec: "Relays make the blocks"). A relay's operator is told, and that is all: no clock is
//! moved, and no rule, vote or wait goes by it.
//!
//! A relay's block has the time its turn began at. The relay proposes it then at the earliest and two turns later at
//! the latest (`turns::timely`), and the proposal is some time on its way. So by a clock that is right it comes between
//! its block's time and two turns after, give or take `AHEAD`; one that does not shows that one of the two clocks is
//! off, or that a link was cut meanwhile. For that it takes two of a relay, each in a decision of its own, and relays
//! with more than a third of the coins.
//!
//! A clock that is ahead by less than two turns cannot be told so from relays that propose late, but the others then
//! take no block of this relay's. That is the second sign: in its last three decisions as proposer they gave their
//! first votes for none. It may have other causes, a payment left out or a cut link, so no more is said of it than
//! that.

use crate::finals::Here;
use crate::votes::{Chain, Heard};
use crate::{Node, lock};
use finality::Said;
use forks::Forks;
use hash::Digest;
use peer::Vote;
use std::collections::HashMap;
use std::time::{Duration, Instant};
use turns::{AHEAD, TURN, Voter};
use tx::Proved;

/// The least time between two lines that say the clock is off.
const HOUR: Duration = Duration::from_secs(3_600);
/// So many blocks of this relay's in a row that the others did not take are a sign.
const REFUSED: u32 = 3;

type Name = [u8; 32];

/// What the other relays' proposals show of this computer's clock: of each relay that votes, and of no other.
#[derive(Default)]
pub(crate) struct Clock {
    /// Its last proposal whose block has not come.
    waits: HashMap<Name, Proposal>,
    /// The decisions it last proposed in, two at most, and how far the clock showed to be off there: 0 if it may be
    /// right, below if it is behind.
    shown: HashMap<Name, Vec<(u64, i128)>>,
    /// This relay's own last proposal of a new block, until its decision is over.
    own: Option<Own>,
    /// How many of its proposals before that, in a row, the others did not take while blocks of others became final.
    refused: u32,
    /// Whether it was said how far it is off, and not since that it is right again; and when a line last came by either
    /// sign.
    off: bool,
    said: Option<Instant>,
}

/// This relay's proposal of a new block.
struct Own {
    block: Digest,
    /// The number of the final block it comes after, and its round.
    after: u64,
    round: u32,
    /// Who gave the first vote of that round for none since, and whether they have more than a third of the coins.
    none: Vec<Name>,
    refused: bool,
}

/// A relay's signed proposal of a new block.
#[derive(Clone, Copy)]
struct Proposal {
    block: Digest,
    /// The number of the final block it comes after.
    after: u64,
    /// The clock's time when it came.
    at: u64,
    /// Whether this node was at an earlier decision then: it may have come late, so it shows a clock that is behind and
    /// nothing else.
    later: bool,
}

impl Clock {
    /// Whether a proposal of `relay` in the decision after the `after`th block would show something new. Of one
    /// decision the first counts alone, and none of an earlier one that somebody sends again.
    fn wants(&self, relay: &Name, after: u64) -> bool {
        let shown = self.shown.get(relay).and_then(|shown| shown.last()).map(|(of, _)| *of);
        shown.max(self.waits.get(relay).map(|waits| waits.after)).is_none_or(|of| after > of)
    }

    /// Notes the time `time` of the block `id`, if a proposal named it. Whether it shows something of the clock.
    fn sees(&mut self, id: &Digest, time: u64) -> bool {
        let Some((relay, came)) = self.waits.iter().find(|(_, waits)| waits.block == *id) else { return false };
        let (relay, came) = (*relay, *came);
        self.waits.remove(&relay);
        let off = off(came.at, time);
        if came.later && off >= 0 {
            return false;
        }
        let shown = self.shown.entry(relay).or_default();
        shown.push((came.after, off));
        shown.drain(..shown.len().saturating_sub(2));
        true
    }

    /// How far `relay` has the clock off: the less of what its last two proposals showed, 0 if one had it right. None
    /// if that is not known.
    fn word(&self, relay: &Name) -> Option<i128> {
        match self.shown.get(relay)?[..] {
            [.., (_, 0)] | [(_, 0), _] => Some(0),
            [(_, one), (_, other)] if (one < 0) == (other < 0) => {
                Some(if one.abs() < other.abs() { one } else { other })
            }
            _ => None,
        }
    }

    /// How far the clock is off by the relays of `list`, each with its coins, 0 if it is right: what those with more
    /// than a third of the coins say. None if no such part says it, or if as many have it ahead as behind.
    fn shows(&self, list: &[Voter]) -> Option<i128> {
        let all: u128 = list.iter().map(|(_, coins)| u128::from(*coins)).sum();
        let part = |says: fn(i128) -> bool| {
            let those =
                list.iter().filter_map(|(name, coins)| Some((self.word(name).filter(|off| says(*off))?, *coins)));
            let (mut offs, coins): (Vec<_>, Vec<_>) = those.unzip();
            offs.sort_unstable();
            let enough = 3 * coins.iter().map(|coins| u128::from(*coins)).sum::<u128>() > all;
            offs.get(offs.len() / 2).copied().filter(|_| enough)
        };
        match (part(|off| off < 0), part(|off| off > 0)) {
            (None, None) => part(|off| off == 0),
            (Some(off), None) | (None, Some(off)) => Some(off),
            (Some(_), Some(_)) => None,
        }
    }

    /// This relay proposes the new `block` in the decision after the `after`th block. Of one decision the last counts.
    fn proposes(&mut self, block: Digest, after: u64, round: u32) {
        self.own = Some(Own { block, after, round, none: Vec::new(), refused: false });
    }

    /// `relay` gave the first vote of the `round` for none, in the decision after the `after`th block, whose relays are
    /// `list`.
    fn refuses(&mut self, relay: Name, after: u64, round: u32, list: &[Voter]) {
        let Some(own) = self.own.as_mut().filter(|own| (own.after, own.round) == (after, round)) else { return };
        if !own.none.contains(&relay) {
            own.none.push(relay);
        }
        let coins = |of: &dyn Fn(&Name) -> bool| -> u128 {
            list.iter().filter(|(name, _)| of(name)).map(|(_, coins)| u128::from(*coins)).sum()
        };
        own.refused = 3 * coins(&|name| own.none.contains(name)) > coins(&|_| true);
    }

    /// Counts this relay's last proposal once a block after its decision's is final, the `last`th, `at` giving each
    /// final block's ID by its number. Whether there was one to count.
    fn ends(&mut self, last: u64, at: impl Fn(u64) -> Option<Digest>) -> bool {
        let Some(own) = self.own.take_if(|own| last > own.after) else { return false };
        let taken = at(own.after + 1) == Some(own.block);
        self.refused = if own.refused && !taken { self.refused.saturating_add(1) } else { 0 };
        true
    }

    /// The line for the relay's operator, if one is due `now`: that the clock is off or may be, by whichever sign, once
    /// an hour at most, and once that it is right again.
    fn says(&mut self, list: &[Voter], now: Instant) -> Option<String> {
        self.waits.retain(|relay, _| list.iter().any(|(name, _)| name == relay));
        self.shown.retain(|relay, _| list.iter().any(|(name, _)| name == relay));
        let shows = self.shows(list);
        if shows == Some(0) && std::mem::take(&mut self.off) {
            return Some("this computer's clock is right again".to_owned());
        }
        let off = shows.filter(|off| *off != 0);
        let sign = off.is_some() || self.refused >= REFUSED;
        if !sign || self.said.is_some_and(|said| now.duration_since(said) < HOUR) {
            return None;
        }
        self.said = Some(now);
        let Some(off) = off else {
            return Some(format!(
                "the other relays did not take this relay's last {REFUSED} blocks: this computer's clock may be off"
            ));
        };
        self.off = true;
        let way = if off < 0 { "behind" } else { "ahead of" };
        let seconds = off.unsigned_abs();
        Some(format!("this computer's clock is about {seconds} seconds {way} the other relays' clocks"))
    }

    /// Whether a line came by either sign, and whether it was said how far the clock is off.
    #[cfg(test)]
    pub(crate) fn told(&self) -> (bool, bool) {
        (self.said.is_some(), self.off)
    }
}

/// How many seconds a clock is ahead that said `at` when the proposal of a block of this `time` came, under 0 if it is
/// behind: 0 if a clock that is right could have said so.
fn off(at: u64, time: u64) -> i128 {
    let since = i128::from(at) - i128::from(time);
    let right = -i128::from(AHEAD)..=i128::from(2 * TURN + AHEAD);
    if right.contains(&since) { 0 } else { since }
}

impl<W: Fn(&[u8; 32], &[u8]) -> [u8; 32] + Sync, P: Fn(Proved<'_>) -> bool + Sync> Node<W, P> {
    /// Notes when the `vote` came, if it proposes a new block and is another relay's on the list of this node's
    /// decision, the one after the `after`th block; and that it is for none. One for a round of it before the `round`
    /// that runs may be sent again, by a peer or by the relay itself, and says nothing of when it was first. What
    /// became of it is `heard`: a proposal of a later decision that found no room is checked here, for a node whose
    /// clock is far behind takes no block and stays where it is. False if its signature is then not the relay's.
    pub(crate) fn times(&self, vote: &Vote, heard: Heard, (after, round): (u64, u32), here: &Here<'_>) -> bool {
        let (relay, later) = (vote.relay, vote.after.0 > after);
        let list = here.forks.last().map_or(&[][..], |last| last.voters.as_slice());
        let other = relay != keys::node_name(self.identity.key()) && list.iter().any(|(name, _)| *name == relay);
        if self.relay.is_none() || !other {
            return true;
        }
        let mut clock = lock(&self.clocks);
        let block = match vote.message.said {
            Said::Proposal(..) if !later && vote.message.round < round => return true,
            Said::Proposal(block, None) if clock.wants(&relay, vote.after.0) => block,
            Said::First(None, _) if heard == Heard::New => {
                clock.refuses(relay, after, vote.message.round, list);
                return true;
            }
            _ => return true,
        };
        let checked = matches!(heard, Heard::New | Heard::Kept);
        if !checked {
            let Some(key) = here.key(&relay).filter(|_| heard == Heard::Dropped && later) else { return true };
            if !keys::vote_verify(&key, &vote.signed(), &vote.signature) {
                return false;
            }
        }
        clock.waits.insert(relay, Proposal { block, after: vote.after.0, at: here.now, later });
        true
    }

    /// Notes the time of the block `id`, which came whether or not this node takes it, and tells the operator if the
    /// proposals now show that the clock is off, or right again.
    pub(crate) fn dated(&self, id: &Digest, time: u64) {
        if !lock(&self.clocks).sees(id, time) {
            return;
        }
        let list = self.chain().last().map_or_else(Vec::new, |last| last.voters.clone());
        if let Some(line) = lock(&self.clocks).says(&list, Instant::now()) {
            eprintln!("{line}");
        }
    }

    /// Counts what became of this relay's last proposal once its decision is over, and tells the operator if the others
    /// did not take the last few.
    pub(crate) fn counts(&self, forks: &Forks) {
        let (Some(last), mut clock) = (forks.last(), lock(&self.clocks)) else { return };
        if clock.ends(last.at.0, |number| forks.at(usize::try_from(number).ok()?))
            && let Some(line) = clock.says(&last.voters, Instant::now())
        {
            eprintln!("{line}");
        }
    }

    /// Notes that this relay proposes the new `block` in the decision after the last final one of `forks`.
    pub(crate) fn proposed(&self, forks: &Forks, block: Digest, round: u32) {
        self.counts(forks);
        if let Some(last) = forks.last() {
            lock(&self.clocks).proposes(block, last.at.0, round);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Three relays with a fifth of the coins each and one with two fifths, and this one, which has none.
    const LIST: [Voter; 4] = [([1; 32], 20), ([2; 32], 20), ([3; 32], 20), ([4; 32], 40)];
    const TIME: u64 = 1_000_000;

    /// `relay` proposes in the decision after the `after`th block, and the clock is `off` by so much then.
    fn proposes(clock: &mut Clock, relay: u8, after: u64, off: i64) {
        comes(clock, relay, after, off, false);
    }

    fn comes(clock: &mut Clock, relay: u8, after: u64, off: i64, later: bool) {
        let (name, mut block) = ([relay; 32], [relay; 64]);
        block[..8].copy_from_slice(&after.to_le_bytes());
        if clock.wants(&name, after) {
            clock.waits.insert(name, Proposal { block, after, at: TIME.saturating_add_signed(off), later });
        }
        clock.sees(&block, TIME);
    }

    /// Two proposals of each relay of `relays`, from the decision after the `after`th block on.
    fn twice(clock: &mut Clock, relays: &[u8], after: u64, off: i64) {
        for (relay, n) in relays.iter().flat_map(|relay| [(relay, 0), (relay, 1)]) {
            proposes(clock, *relay, after + n, off);
        }
    }

    fn late() -> i64 {
        i64::try_from(2 * TURN + AHEAD).unwrap()
    }

    #[test]
    fn a_clock_that_is_right_is_never_called_wrong_and_one_a_second_worse_is() {
        for right in [0, -3, 1, late()] {
            let mut clock = Clock::default();
            twice(&mut clock, &[1, 2, 3, 4], 1, right);
            assert_eq!((clock.shows(&LIST), clock.says(&LIST, Instant::now())), (Some(0), None), "{right}");
        }
        for (wrong, line) in [(-4, "4 seconds behind"), (late() + 1, "seconds ahead of")] {
            let mut clock = Clock::default();
            twice(&mut clock, &[1, 2], 1, wrong);
            assert_eq!(clock.shows(&LIST), Some(i128::from(wrong)));
            let said = clock.says(&LIST, Instant::now()).unwrap();
            assert!(said.contains(line), "{said}");
        }
    }

    #[test]
    fn it_takes_more_than_a_third_of_the_coins_the_same_way() {
        let mut clock = Clock::default();
        twice(&mut clock, &[1], 1, -60);
        assert_eq!(clock.shows(&LIST), None, "a fifth");
        twice(&mut clock, &[2], 1, 60);
        assert_eq!(clock.shows(&LIST), None, "a fifth each way");
        twice(&mut clock, &[3], 1, -50);
        assert_eq!(clock.shows(&LIST), Some(-50), "two fifths");
        twice(&mut clock, &[4], 1, 60);
        assert_eq!((clock.shows(&LIST), clock.says(&LIST, Instant::now())), (None, None), "over a third both ways");
        // Exactly a third is not more.
        let three = [([1; 32], 20), ([3; 32], 40), ([9; 32], 0)];
        clock.shown.remove(&[3; 32]);
        assert_eq!(clock.shows(&three), None);
    }

    #[test]
    fn it_takes_two_proposals_of_a_relay_each_in_a_decision_of_its_own() {
        let mut clock = Clock::default();
        proposes(&mut clock, 4, 7, 90);
        for again in [90, 91] {
            proposes(&mut clock, 4, 7, again);
            proposes(&mut clock, 4, 6, again);
        }
        assert_eq!(
            (clock.shown[&[4; 32]].len(), clock.shows(&LIST)),
            (1, None),
            "the same one again, and an older one"
        );
        // One came late, for the link was cut: the next shows the clock right.
        proposes(&mut clock, 4, 8, 1);
        assert_eq!(clock.shows(&LIST), Some(0));
        proposes(&mut clock, 4, 9, 90);
        assert_eq!(clock.shows(&LIST), Some(0), "one of its last two had it right");
        proposes(&mut clock, 4, 10, 80);
        assert_eq!(clock.shows(&LIST), Some(80), "the less of the two");
        proposes(&mut clock, 4, 11, -80);
        assert_eq!(clock.shows(&LIST), None);
        assert_eq!(clock.shown[&[4; 32]].len(), 2);
    }

    #[test]
    fn it_is_said_once_an_hour_and_once_that_it_is_right_again() {
        let (mut clock, start) = (Clock::default(), Instant::now());
        twice(&mut clock, &[4], 1, -60);
        assert!(clock.says(&LIST, start).is_some() && clock.says(&LIST, start + HOUR / 2).is_none());
        assert!(clock.says(&LIST, start + HOUR).is_some(), "an hour later it is off still");
        twice(&mut clock, &[4], 3, 0);
        assert_eq!(clock.says(&LIST, start + HOUR).as_deref(), Some("this computer's clock is right again"));
        assert_eq!(clock.says(&LIST, start + HOUR), None);
        // Off again within the hour: not said, and so neither that it is right again.
        twice(&mut clock, &[4], 5, -60);
        assert_eq!(clock.says(&LIST, start + HOUR + HOUR / 2), None);
        twice(&mut clock, &[4], 7, 0);
        assert_eq!(clock.says(&LIST, start + HOUR + HOUR / 2), None);
        twice(&mut clock, &[4], 9, 60);
        assert!(clock.says(&LIST, start + 2 * HOUR).is_some());
    }

    /// This relay proposes in the decision after the `after`th block, those of `none` give their first votes for none,
    /// and its block or another becomes final. Returns the line that comes of it at the time `now`.
    fn refused(clock: &mut Clock, after: u64, none: &[u8], taken: bool, now: Instant) -> Option<String> {
        let (own, other) = ([9; 64], [8; 64]);
        clock.proposes(own, after, 0);
        for relay in none {
            clock.refuses([*relay; 32], after, 0, &LIST);
        }
        assert!(!clock.ends(after, |_| None), "it is not over");
        assert!(clock.ends(after + 1, |number| (number == after + 1).then_some(if taken { own } else { other })));
        assert!(!clock.ends(after + 1, |_| None), "it counts once");
        clock.says(&LIST, now)
    }

    #[test]
    fn a_relay_whose_last_three_blocks_the_others_did_not_take_is_told_so() {
        let (mut clock, start) = (Clock::default(), Instant::now());
        for (after, taken) in [(1, false), (2, false), (3, true), (4, false), (5, false)] {
            assert_eq!(refused(&mut clock, after, &[1, 2], taken, start), None, "after {after}");
        }
        // A fifth of the coins is no third, however often it says so, and the count begins again.
        assert_eq!(refused(&mut clock, 6, &[1, 1, 1], false, start), None);
        assert_eq!(clock.refused, 0);
        for after in [7, 8] {
            assert_eq!(refused(&mut clock, after, &[4], false, start), None);
        }
        let line = refused(&mut clock, 9, &[4], false, start).unwrap();
        assert_eq!(line, "the other relays did not take this relay's last 3 blocks: this computer's clock may be off");
        assert_eq!(refused(&mut clock, 10, &[4], false, start + HOUR / 2), None);
        assert!(refused(&mut clock, 11, &[4], false, start + HOUR).is_some());
        assert_eq!(clock.told(), (true, false), "how far it is off was not said");
    }

    #[test]
    fn what_was_not_taken_counts_once_a_decision_and_only_the_votes_of_its_round() {
        let mut clock = Clock::default();
        for round in [0, 4, 8] {
            clock.proposes([9; 64], 1, round);
            clock.refuses([4; 32], 1, round, &LIST);
        }
        assert!(!clock.ends(1, |_| None) && clock.refused == 0, "no other block was final in between");
        assert!(clock.ends(2, |_| Some([8; 64])) && clock.refused == 1);
        // For none in another round, or in a decision gone by.
        clock.proposes([9; 64], 2, 0);
        clock.refuses([4; 32], 2, 1, &LIST);
        clock.refuses([4; 32], 1, 0, &LIST);
        assert!(clock.ends(3, |_| Some([8; 64])) && clock.refused == 0);
        clock.refuses([4; 32], 3, 0, &LIST);
        assert!(clock.own.is_none());
    }

    #[test]
    fn both_signs_at_once_give_one_line() {
        let (mut clock, start) = (Clock::default(), Instant::now());
        for after in [1, 2] {
            assert_eq!(refused(&mut clock, after, &[4], false, start), None);
        }
        twice(&mut clock, &[4], 1, -60);
        let line = refused(&mut clock, 3, &[4], false, start).unwrap();
        assert!(line.contains("60 seconds behind"), "the one that says more: {line}");
        assert_eq!(clock.says(&LIST, start), None);
        assert_eq!(refused(&mut clock, 4, &[4], false, start), None);
        // The other way round too.
        let mut clock = Clock::default();
        for after in [1, 2, 3] {
            assert_eq!(refused(&mut clock, after, &[4], false, start).is_some(), after == 3);
        }
        twice(&mut clock, &[4], 1, -60);
        assert_eq!(clock.says(&LIST, start), None);
        assert!(clock.says(&LIST, start + HOUR).unwrap().contains("behind"));
    }

    #[test]
    fn what_came_for_a_later_decision_shows_only_a_clock_that_is_behind() {
        let mut clock = Clock::default();
        for after in 1..4 {
            comes(&mut clock, 4, after, 500, true);
            comes(&mut clock, 3, after, 0, true);
        }
        assert!(clock.shown.is_empty(), "they came late, for this node is behind");
        comes(&mut clock, 4, 4, -500, true);
        comes(&mut clock, 4, 5, -400, true);
        assert_eq!(clock.shows(&LIST), Some(-400));
        // Nothing is kept of a relay that votes no more.
        assert_eq!(clock.says(&LIST[..3], Instant::now()), None);
        assert!(clock.shown.is_empty() && clock.waits.is_empty());
    }
}
