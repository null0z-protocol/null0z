use super::*;
use std::cell::Cell;
use std::collections::VecDeque;

/// Voters in these tests, alike in coins: four of five are more than two thirds.
const VOTERS: usize = 5;

/// What the voters see, and what one makes when it is to propose.
struct World<'a> {
    fresh: &'a dyn Fn(usize, &Id) -> bool,
    makes: &'a dyn Fn(usize) -> Id,
    /// Called as the waits of a round end.
    time: &'a dyn Fn(),
}

/// The world as one voter sees it.
struct Eyes<'a>(&'a World<'a>, usize);

impl Judge for Eyes<'_> {
    fn fresh(&self, block: &Id, _: u32) -> bool {
        (self.0.fresh)(self.1, block)
    }
}

/// Honest voters and what is on its way between them.
struct Net<'a> {
    world: &'a World<'a>,
    voters: Vec<Decision>,
    posts: VecDeque<(usize, usize, Message)>,
    makers: Vec<usize>,
    waits: Vec<(usize, u32, Step)>,
    last: Vec<Option<Id>>,
}

impl<'a> Net<'a> {
    fn new(world: &'a World<'a>) -> Self {
        let (posts, makers, waits) = (VecDeque::new(), Vec::new(), Vec::new());
        let mut net = Self { world, voters: Vec::new(), posts, makers, waits, last: vec![None; VOTERS] };
        for me in 0..VOTERS {
            let (voter, acts) = Decision::new(vec![7; VOTERS], me, &[]);
            net.voters.push(voter);
            net.acts(me, acts);
        }
        net
    }

    fn acts(&mut self, me: usize, acts: Vec<Act>) {
        for act in acts {
            match act {
                Act::Say(message) => {
                    self.posts.extend((0..VOTERS).filter(|&to| to != me).map(|to| (me, to, message)));
                }
                Act::Propose => self.makers.push(me),
                Act::Wait(round, step) => self.waits.push((me, round, step)),
                Act::Final(block) => assert_eq!(self.last[me].replace(block), None, "final once"),
            }
        }
    }

    /// Brings every message but the late ones, which stay on their way, until nobody has anything to say.
    fn bring(&mut self, late: impl Fn(usize, usize, &Message) -> bool) {
        let mut held = VecDeque::new();
        loop {
            if let Some(me) = self.makers.pop() {
                let acts = self.voters[me].propose((self.world.makes)(me), &Eyes(self.world, me));
                self.acts(me, acts);
            } else if let Some((from, to, message)) = self.posts.pop_front() {
                if late(from, to, &message) {
                    held.push_back((from, to, message));
                } else {
                    let acts = self.voters[to].heard(from, message, &Eyes(self.world, to));
                    self.acts(to, acts);
                }
            } else {
                self.posts = held;
                return;
            }
        }
    }

    /// Ends the waits begun so far.
    fn wait(&mut self) {
        (self.world.time)();
        for (me, round, step) in take(&mut self.waits) {
            let acts = self.voters[me].waited(round, step, &Eyes(self.world, me));
            self.acts(me, acts);
        }
    }

    /// The block final for all, once it is, with the round the last of them was in; none if `rounds` go by without.
    fn ends(&mut self, rounds: u32) -> Option<(Id, u32)> {
        loop {
            self.bring(|_, _, _| false);
            let round = self.voters.iter().map(|voter| voter.round).max()?;
            if self.last.iter().all(Option::is_some) {
                assert!(self.last.iter().all(|last| *last == self.last[0]), "one block for all");
                return Some((self.last[0]?, round));
            }
            if round >= rounds {
                assert!(self.last.iter().all(Option::is_none), "all or none");
                return None;
            }
            self.wait();
        }
    }

    /// A first round in which the block proposed has two thirds of the first votes, seen in time by the two voters
    /// `bound` alone. One more has the proposal late and votes for none; each of the others misses one vote.
    fn split(&mut self, bound: [usize; 2], asleep: usize) {
        let rest: Vec<usize> = (0..VOTERS).filter(|voter| !bound.contains(voter) && *voter != asleep).collect();
        let missed = |to: usize| if to == rest[0] { rest[1] } else { rest[0] };
        let late = |from: usize, to: usize, message: &Message| match message.said {
            Said::Proposal(..) => message.round == 0 && to == asleep,
            Said::First(..) => message.round == 0 && !bound.contains(&to) && from == missed(to),
            Said::Second(_) => false,
        };
        for _ in 0..3 {
            self.bring(late);
            self.wait();
        }
        for (at, voter) in self.voters.iter().enumerate() {
            assert_eq!((voter.round, voter.bound.is_some()), (1, bound.contains(&at)), "two fifths are bound");
        }
    }
}

/// Each two voters that may be bound in the first round, whose proposer is voter 0, and each that may sleep.
fn splits() -> impl Iterator<Item = ([usize; 2], usize)> {
    let pairs = (0..VOTERS).flat_map(|a| (a + 1..VOTERS).map(move |b| [a, b]));
    pairs.flat_map(|bound| (1..VOTERS).filter(move |asleep| !bound.contains(asleep)).map(move |asleep| (bound, asleep)))
}

/// A block of a kind, with its time.
fn block(kind: u8, time: u64) -> Id {
    let mut id = [kind; 64];
    id[..8].copy_from_slice(&time.to_le_bytes());
    id
}

fn time(block: &Id) -> u64 {
    u64::from_le_bytes(std::array::from_fn(|byte| block[byte]))
}

/// Five who agree decide in the first round, whatever the last of them has yet to hear.
#[test]
fn voters_who_agree_decide_at_once() {
    let mined = block(1, 0);
    let world = World { fresh: &|_, _| true, makes: &|_| mined, time: &|| panic!("no wait") };
    assert_eq!(Net::new(&world).ends(0), Some((mined, 0)));
}

/// Two fifths are bound to a mined block, and then another branch has more work: the bound may vote for theirs alone,
/// and nobody would have it now. Asked of new proposals only, the five make the first block final when one of the bound
/// proposes it.
#[test]
fn a_branch_that_gets_more_work_does_not_stop_the_votes() {
    let (ours, theirs) = (block(1, 0), block(2, 0));
    for (bound, asleep) in splits() {
        let best = Cell::new(ours);
        let (fresh, makes) = (|_: usize, block: &Id| *block == best.get(), |_: usize| best.get());
        let world = World { fresh: &fresh, makes: &makes, time: &|| () };
        let mut net = Net::new(&world);
        net.split(bound, asleep);
        best.set(theirs);
        let end = net.ends(100);
        assert!(end.is_some_and(|(last, round)| last == ours && round <= 5), "{end:?}");
    }
}

/// The same with a block whose time has passed: fresh in the first round, no longer in a later one.
#[test]
fn a_block_whose_time_has_passed_does_not_stop_the_votes() {
    for (bound, asleep) in splits() {
        let clock = Cell::new(1_000);
        let fresh = |_: usize, block: &Id| time(block).abs_diff(clock.get()) <= 4;
        let (makes, passes) = (|_: usize| block(3, clock.get()), || clock.set(clock.get() + 3));
        let world = World { fresh: &fresh, makes: &makes, time: &passes };
        let mut net = Net::new(&world);
        net.split(bound, asleep);
        let end = net.ends(100);
        assert!(end.is_some_and(|(last, round)| last == block(3, 1_000) && round <= 5), "{end:?}");
    }
}

/// The first relay block after the way back stands on a mined block, whose time may be ten minutes ahead of the clock.
/// It must be later than that block, so it cannot be near the clock: asked only that, voters wait the ten minutes out.
/// It is fresh too if its time is the first its parent leaves.
#[test]
fn the_first_relay_block_upon_a_mined_one_waits_for_no_clock() {
    let mined = block(1, 1_600);
    for mended in [false, true] {
        let clock = Cell::new(1_000);
        let first = time(&mined) + 1;
        let near = |block: &Id| time(block) <= clock.get() + 4 || mended && time(block) == first;
        let fresh = |_: usize, block: &Id| time(block) >= first && near(block);
        let (makes, passes) = (|_: usize| block(3, first.max(clock.get())), || clock.set(clock.get() + 3));
        let world = World { fresh: &fresh, makes: &makes, time: &passes };
        let (last, round) = Net::new(&world).ends(1_000).expect("it ends");
        assert_eq!(last, block(3, first));
        assert_eq!((round == 0, clock.get() >= time(&mined) - 4), (mended, !mended));
    }
}

/// A block made for this round alone is fresh: proposed in another it has no vote, and proposed again on the two thirds
/// of its own round it is not asked after.
#[test]
fn a_block_is_judged_by_the_round_it_is_proposed_in_unless_two_thirds_stand_behind_it() {
    struct Made(u32);
    impl Judge for Made {
        fn fresh(&self, _: &Id, round: u32) -> bool {
            round == self.0
        }
    }
    let (id, firsts) = (block(1, 0), |round| [0, 1, 2].map(|from| (from, message(round, Said::First(None, None)))));
    for made in 0..3 {
        let mut voter = fourth();
        voter.handed(&firsts(1), &Made(made));
        let acts = voter.heard(1, message(1, Said::Proposal(id, None)), &Made(made));
        let says = Said::First((made == 1).then_some(id), None);
        assert!(acts.contains(&Act::Say(message(1, says))), "made for {made}: {acts:?}");
    }
    let backed = [0, 1, 2].map(|from| (from, message(0, Said::First(Some(id), None))));
    let mut voter = fourth();
    voter.handed(&backed, &Made(0));
    voter.handed(&firsts(1), &Made(0));
    let acts = voter.heard(1, message(1, Said::Proposal(id, Some(0))), &Made(0));
    assert!(acts.contains(&Act::Say(message(1, Said::First(Some(id), Some(0))))), "{acts:?}");
}

/// Any block is fresh.
struct Any;

impl Judge for Any {
    fn fresh(&self, _: &Id, _: u32) -> bool {
        true
    }
}

const fn message(round: u32, said: Said) -> Message {
    Message { round, said }
}

/// Voter 3 of four alike, who has yet to hear anything.
fn fourth() -> Decision {
    Decision::new(vec![1; 4], 3, &[]).0
}

/// Only the proposer of a round proposes in it, and nobody votes who is not on the list.
#[test]
fn nobody_speaks_out_of_place() {
    let mut voter = fourth();
    let proposal = message(0, Said::Proposal(block(1, 0), None));
    assert_eq!(voter.heard(1, proposal, &Any), []);
    for stranger in 4..9 {
        let vote = message(0, Said::Second(Some(block(1, 0))));
        assert_eq!(voter.heard(stranger, vote, &Any), []);
        assert_eq!(voter.handed(&[(stranger, vote); 3], &Any), []);
    }
    assert!(voter.rounds[&0] == Round::default());
    let first = message(0, Said::First(Some(block(1, 0)), None));
    assert_eq!(voter.heard(0, proposal, &Any), [Act::Say(first)]);
    voter.handed(&[0, 1, 2, 4].map(|from| (from, message(1, Said::First(Some(block(1, 0)), None)))), &Any);
    assert_eq!(voter.rounds[&1].votes.len(), 3, "nor is a stranger's vote kept among two thirds");
}

/// A block this voter does not have, or that breaks the rules, has its vote from it only once more than two thirds stand
/// behind it: one of them at least is honest and has checked it.
#[test]
fn a_block_unknown_here_has_a_vote_with_two_thirds_behind_it_alone() {
    struct Nothing;
    impl Judge for Nothing {
        fn fresh(&self, _: &Id, _: u32) -> bool {
            false
        }
    }
    let (strange, first) = (block(1, 0), |block, rests| Said::First(block, rests));
    let backed = [0, 1, 2].map(|from| (from, message(0, first(Some(strange), None))));

    let mut voter = fourth();
    let none = Act::Say(message(0, first(None, None)));
    assert_eq!(voter.heard(0, message(0, Said::Proposal(strange, None)), &Nothing), [none]);
    assert_eq!(voter.handed(&backed[..2], &Nothing), [Act::Wait(0, Step::Second)]);
    assert_eq!(voter.handed(&backed, &Nothing), [Act::Say(message(0, Said::Second(Some(strange))))]);
    assert_eq!(voter.heard(0, message(1, first(None, None)), &Nothing), []);
    let acts = voter.heard(1, message(1, Said::Proposal(strange, Some(0))), &Nothing);
    assert_eq!(acts, [Act::Wait(1, Step::First), Act::Say(message(1, first(Some(strange), Some(0))))]);
}

/// A voter that starts again with the votes it rested on goes on a round later, as bound as it was, and hands on what
/// bound it.
#[test]
fn a_voter_that_starts_again_is_bound_as_before() {
    let (old, new) = (block(1, 0), block(2, 0));
    let first = message(0, Said::First(Some(old), None));
    let mut voter = fourth();
    let mut acts = voter.heard(0, message(0, Said::Proposal(old, None)), &Any);
    acts.extend([0, 1].iter().flat_map(|from| voter.heard(*from, first, &Any)));
    let second = message(0, Said::Second(Some(old)));
    assert_eq!(acts, [Act::Say(first), Act::Say(second)]);

    let before = [voter.rests(), vec![(3, second)]].concat();
    let (mut again, acts) = Decision::new(vec![1; 4], 3, &before);
    assert_eq!((acts, again.round, again.step), (vec![], 0, Step::Done));
    assert_eq!((again.bound, again.backed), (Some((0, old)), Some((0, old))));
    assert_eq!(again.waited(0, Step::Done, &Any), [Act::Wait(1, Step::First)]);
    assert_eq!(again.rests(), before);
    let taken = again.clone().heard(1, message(1, Said::Proposal(old, Some(0))), &Any);
    assert_eq!(taken, [Act::Say(message(1, Said::First(Some(old), Some(0))))]);
    let refused = again.heard(1, message(1, Said::Proposal(new, None)), &Any);
    assert_eq!(refused, [Act::Say(message(1, Said::First(None, None)))]);
    // With the turn it proposes that block again.
    let before = [[0, 1, 2].map(|from| (from, first)).as_slice(), &[(1, second)]].concat();
    let (mut turn, acts) = Decision::new(vec![1; 4], 1, &before);
    assert_eq!(acts, []);
    assert_eq!(turn.waited(0, Step::Done, &Any)[0], Act::Say(message(1, Said::Proposal(old, Some(0)))));
    // What it had not yet signed in the round it signs still: its second vote after its first, both after its proposal.
    let (mut again, acts) = Decision::new(vec![1; 4], 3, &[(3, first)]);
    assert_eq!((acts, again.handed(&[], &Any)), (vec![], vec![]));
    assert_eq!(again.heard(0, message(0, Said::Proposal(old, None)), &Any), []);
    assert_eq!([0, 1].map(|from| again.heard(from, first, &Any)), [vec![], vec![Act::Say(second)]]);
    // It stops between the two, both of which its proposal brought: the two thirds are written with the first.
    let mut voter = fourth();
    assert_eq!([0, 1].map(|from| voter.heard(from, first, &Any)), [vec![], vec![]]);
    assert_eq!(voter.heard(0, message(0, Said::Proposal(old, None)), &Any), [Act::Say(first), Act::Say(second)]);
    let (mut again, acts) = Decision::new(vec![1; 4], 3, &[voter.rests(), vec![(3, first)]].concat());
    assert_eq!((acts, again.backed, again.bound), (vec![], Some((0, old)), None));
    assert_eq!(again.heard(0, message(0, Said::Proposal(old, None)), &Any), [Act::Say(second)]);
    assert_eq!((again.bound, again.waited(0, Step::Second, &Any)), (Some((0, old)), vec![]), "and once");
    // With the second written too, it gives none again.
    let (mut again, _) = Decision::new(vec![1; 4], 3, &[voter.rests(), vec![(3, first), (3, second)]].concat());
    assert_eq!((again.heard(0, message(0, Said::Proposal(old, None)), &Any), again.bound), (vec![], Some((0, old))));
    let (mut again, acts) = Decision::new(vec![1; 4], 0, &[(0, message(0, Said::Proposal(old, None)))]);
    // The proposer waits as the others do: started again, or with no block to propose, it votes for none in the end.
    let wait = Act::Wait(0, Step::First);
    assert_eq!((acts, again.propose(new, &Any)), (vec![wait], vec![Act::Say(first)]));
    let (mut none, acts) = Decision::new(vec![1; 4], 0, &[]);
    assert_eq!(acts, [Act::Propose, wait]);
    assert_eq!(none.waited(0, Step::First, &Any), [Act::Say(message(0, Said::First(None, None)))]);
    assert_eq!(none.propose(new, &Any), [], "too late for this round");
    // One that signed nothing begins at the beginning, whatever it had heard.
    let (none, acts) = Decision::new(vec![1; 4], 3, &before);
    assert_eq!((none.round, none.bound, acts), (0, None, vec![Act::Wait(0, Step::First)]));
}

/// Who gave a block its second vote votes for another only once it sees that one had two thirds in a later round.
#[test]
fn a_bound_voter_is_freed_by_later_two_thirds_alone() {
    let (old, new) = (block(1, 0), block(2, 0));
    let mut voter = fourth();
    voter.heard(0, message(0, Said::Proposal(old, None)), &Any);
    voter.heard(0, message(0, Said::First(Some(old), None)), &Any);
    let bound = voter.heard(1, message(0, Said::First(Some(old), None)), &Any);
    assert_eq!(bound, [Act::Say(message(0, Said::Second(Some(old))))]);

    let mut fresh = voter.clone();
    fresh.waited(0, Step::Done, &Any);
    let acts = fresh.heard(1, message(1, Said::Proposal(new, None)), &Any);
    assert_eq!(acts, [Act::Say(message(1, Said::First(None, None)))], "fresh is no cause");

    voter.heard(0, message(2, Said::First(None, None)), &Any);
    let acts = voter.heard(2, message(2, Said::Proposal(new, Some(1))), &Any);
    assert_eq!(acts, [Act::Wait(2, Step::First)], "no answer yet");
    let backed = [0, 1, 2].map(|from| (from, message(1, Said::First(Some(new), None))));
    let freed = message(2, Said::First(Some(new), Some(1)));
    assert_eq!(voter.handed(&backed, &Any), [Act::Say(freed)]);
}

/// The last of five alike, which signs none of its words against another of them.
struct Last(Decision, Vec<Message>);

impl Last {
    fn acts(&mut self, acts: Vec<Act>) {
        let said = acts.into_iter().filter_map(|act| if let Act::Say(message) = act { Some(message) } else { None });
        self.1.extend(said);
        let against = |one: &Message| self.1.iter().any(|other| one.against(*other));
        assert!(!self.1.iter().any(against), "an honest voter is shown by its own votes: {:?}", self.1);
    }

    /// What it says to the proposal of its round.
    fn proposed(&mut self, block: Id, rests: Option<u32>) -> Option<Said> {
        let round = self.0.round;
        let acts = self.0.heard(turn(round, 5), message(round, Said::Proposal(block, rests)), &Any);
        self.acts(acts);
        self.1.last().map(|message| message.said)
    }

    /// The first votes of all others in `round` come.
    fn firsts(&mut self, round: u32, block: Id, rests: Option<u32>) {
        let firsts = [0, 1, 2, 3].map(|from| (from, message(round, Said::First(Some(block), rests))));
        let acts = self.0.handed(&firsts, &Any);
        self.acts(acts);
    }

    /// The waits of its round end.
    fn wait(&mut self) {
        let round = self.0.round;
        for step in [Step::First, Step::Second, Step::Done] {
            let acts = self.0.waited(round, step, &Any);
            self.acts(acts);
        }
    }
}

/// A voter bound to one block and then, by later two thirds, to another gives that one no first vote that names no round:
/// its second vote for the first block would be against it.
#[test]
fn a_voter_bound_anew_gives_no_vote_that_names_no_round() {
    let (old, new) = (block(1, 0), block(2, 0));
    let mut voter = Last(Decision::new(vec![1; 5], 4, &[]).0, vec![]);
    assert_eq!(voter.proposed(old, None), Some(Said::First(Some(old), None)));
    voter.firsts(0, old, None);
    voter.wait();
    assert_eq!(voter.proposed(new, None), Some(Said::First(None, None)));
    voter.firsts(1, new, None);
    assert_eq!((voter.0.bound, voter.1.last()), (Some((1, new)), Some(&message(1, Said::Second(Some(new))))));
    voter.wait();
    let mut named = Last(voter.0.clone(), voter.1.clone());
    assert_eq!(voter.proposed(new, None), Some(Said::First(None, None)));
    assert_eq!(named.proposed(new, Some(1)), Some(Said::First(Some(new), Some(1))), "with its cause it does");
}

/// Nor one that names a round before its second vote for the first block, with every voter honest and votes late alone.
#[test]
fn a_voter_bound_anew_gives_no_vote_that_names_too_early_a_round() {
    let (old, new) = (block(1, 0), block(2, 0));
    let mut voter = Last(Decision::new(vec![1; 5], 4, &[]).0, vec![]);
    assert_eq!(voter.proposed(new, None), Some(Said::First(Some(new), None)));
    voter.wait();
    assert_eq!(voter.proposed(old, None), Some(Said::First(Some(old), None)));
    voter.firsts(1, old, None);
    voter.wait();
    // The first votes of the first round come now.
    voter.firsts(0, new, None);
    assert_eq!(voter.proposed(new, Some(0)), Some(Said::First(None, None)));
    voter.firsts(2, new, Some(0));
    assert_eq!(voter.0.bound, Some((2, new)));
    voter.wait();
    let mut named = Last(voter.0.clone(), voter.1.clone());
    assert_eq!(voter.proposed(new, Some(0)), Some(Said::First(None, None)));
    assert_eq!(named.proposed(new, Some(2)), Some(Said::First(Some(new), Some(2))), "with its cause it does");
}

/// One voter signs for a thousand blocks, in a thousand rounds: two votes of a kind are kept of this round and the
/// next, which prove what it did, and are handed on. A third is kept with two thirds for its block, once.
#[test]
fn what_one_voter_signs_does_not_fill_the_memory() {
    let mut voter = fourth();
    let kept = |voter: &Decision| voter.rounds.values().map(|round| round.votes.len()).sum::<usize>();
    for time in 0..1_000 {
        let round = u32::try_from(time).expect("few");
        let block = block(1, time);
        for said in [Said::Proposal(block, None), Said::First(Some(block), None), Said::Second(Some(block))] {
            for round in [0, 1, round] {
                assert_eq!(voter.heard(1, message(round, said), &Any), []);
            }
        }
    }
    assert_eq!((kept(&voter), voter.rounds.len()), (8, 2));
    assert_eq!((voter.rests().len(), voter.twice().count()), (0, 8), "both of each two are handed on");

    let backed = |rests: Option<u32>| [0, 1, 2].map(|from| (from, message(0, Said::First(Some(block(2, 0)), rests))));
    let of_one = |voter: &Decision| {
        let all = voter.rounds[&0].votes.iter();
        all.filter(|(from, said)| *from == 1 && matches!(said, Said::First(..))).count()
    };
    voter.handed(&backed(None)[..2], &Any);
    assert_eq!(of_one(&voter), 2, "half are not two thirds");
    for rests in 0..1_000 {
        voter.handed(&backed(Some(rests)), &Any);
    }
    assert!(of_one(&voter) == 2 && !voter.backed_in(0, block(2, 0)), "none of them names an earlier round");
    for _ in 0..2 {
        voter.handed(&backed(None), &Any);
    }
    assert!(of_one(&voter) == 3 && voter.backed_in(0, block(2, 0)));
}

/// A first vote that names a round counts only where that round's two thirds for its block are known, and they are
/// handed on with it. A voter who fills both its places with votes that name none such is still counted by its good
/// one.
#[test]
fn a_first_vote_counts_only_with_the_two_thirds_it_names() {
    let of = |round, rests| [0, 1, 2].map(|from| (from, message(round, Said::First(Some(block(1, 0)), rests))));
    let mut voter = fourth();
    voter.heard(0, message(2, Said::First(None, None)), &Any);
    voter.heard(1, message(2, Said::First(None, None)), &Any);
    for junk in [1, 2] {
        voter.heard(2, message(2, Said::First(Some(block(1, 0)), Some(junk))), &Any);
    }
    voter.handed(&of(2, Some(0)), &Any);
    assert!(!voter.backed_in(2, block(1, 0)), "nothing is known of the round they name");
    let mut told = voter.clone();
    voter.handed(&of(0, None), &Any);
    voter.handed(&of(2, Some(0)), &Any);
    assert!(voter.backed_in(2, block(1, 0)));
    voter.heard(2, message(2, Said::Proposal(block(1, 0), Some(0))), &Any);
    assert_eq!(voter.backed, Some((2, block(1, 0))));
    told.handed(&voter.rests(), &Any);
    assert!(told.backed_in(2, block(1, 0)), "what it rests on brings all that makes it count");
}

/// Each message has one form in bytes, and no other bytes are one.
#[test]
fn a_message_crosses_whole_in_one_form() {
    let a = block(1, 0);
    let all = [None, Some(1), Some(u32::MAX)].into_iter().flat_map(|rests| {
        [Said::Proposal(a, rests), Said::First(Some(a), rests), Said::First(None, None), Said::Second(Some(a))]
    });
    let all: BTreeSet<Said> = all.chain([Said::Second(None)]).collect();
    let forms: BTreeSet<_> = all.iter().map(|&said| message(7, said).encode()).collect();
    assert_eq!((all.len(), forms.len()), (9, 9), "no two alike");
    for said in all {
        let (made, bytes) = (message(7, said), message(7, said).encode());
        let mut b = &[&bytes[..], &[5]].concat()[..];
        assert_eq!((Message::decode(&mut b), b), (Some(made), &[5][..]));
        for short in 0..bytes.len() {
            assert_eq!(Message::decode(&mut &bytes[..short]), None);
        }
        for at in 4..bytes.len() {
            let mut other = bytes.clone();
            other[at] ^= 4;
            let read = Message::decode(&mut &other[..]);
            assert!(read.is_none_or(|read| read != made && read.encode() == other), "{said:?} {at}");
        }
    }
    assert_eq!(Message::decode(&mut &message(1, Said::First(None, Some(0))).encode()[..]), None, "rests on nothing");
}

/// Two messages prove a wrong if no honest voter says both, whichever comes first.
#[test]
fn what_two_messages_prove() {
    let [a, b] = [1, 2].map(|kind| Some(block(kind, 0)));
    let first = |round, vote, rests| message(round, Said::First(vote, rests));
    let second = |round, vote| message(round, Said::Second(vote));
    let proposal = |rests| message(3, Said::Proposal(block(1, 0), rests));
    for (one, other, against) in [
        (first(3, a, None), first(3, b, None), true),
        (first(3, a, None), first(3, a, Some(1)), true),
        (first(3, a, None), first(3, None, None), true),
        (second(3, a), second(3, None), true),
        (proposal(None), proposal(Some(1)), true),
        (first(3, a, None), first(3, a, None), false),
        (first(3, a, None), second(3, b), false),
        (first(3, a, None), first(4, b, None), false),
        (second(3, a), second(4, b), false),
        (second(3, a), first(5, b, None), true),
        (second(3, a), first(5, b, Some(2)), true),
        (second(3, a), first(5, b, Some(3)), false),
        (second(3, a), first(5, a, None), false),
        (second(3, a), first(5, None, None), false),
        (second(3, None), first(5, b, None), false),
        (second(5, a), first(3, b, None), false),
    ] {
        assert_eq!([one.against(other), other.against(one)], [against; 2], "{one:?} {other:?}");
    }
}

/// Voters with more than a third in later rounds are followed at once, to the round that so many have reached; one
/// alone is not.
#[test]
fn a_voter_left_behind_goes_where_the_others_are() {
    let mut voter = fourth();
    let vote = |round| message(round, Said::First(None, None));
    assert_eq!(voter.heard(0, vote(9), &Any), []);
    assert_eq!(voter.heard(1, vote(5), &Any), [Act::Wait(5, Step::First)]);
    assert_eq!(voter.heard(2, vote(9), &Any), [Act::Wait(9, Step::First)]);
    assert_eq!(voter.rounds[&9].votes.len(), 1, "what took it there is kept");
}

/// Once a block is final there is nothing left to do, wherever the others are; what made it final is handed on.
#[test]
fn nothing_follows_a_final_block() {
    let mut voter = fourth();
    let last = [0, 1, 2].map(|from| (from, message(0, Said::Second(Some(block(1, 0))))));
    assert_eq!(voter.handed(&last, &Any), [Act::Final(block(1, 0))]);
    for from in 0..3 {
        assert_eq!(voter.heard(from, message(5, Said::First(None, None)), &Any), []);
    }
    assert_eq!(voter.waited(0, Step::First, &Any), []);
    assert_eq!(voter.rests(), last);
}

/// Two thirds of the first votes for none, and the second vote is for none too: there is nothing to wait for.
#[test]
fn two_thirds_for_none_are_not_waited_out() {
    let mut voter = fourth();
    voter.waited(0, Step::First, &Any);
    let none = message(0, Said::First(None, None));
    assert_eq!(voter.heard(0, none, &Any), []);
    assert_eq!(voter.heard(1, none, &Any), [Act::Say(message(0, Said::Second(None)))]);
}

/// The first vote for a block that had two thirds before names that round, and for none names none.
#[test]
fn a_first_vote_names_the_round_it_rests_on() {
    let (old, new) = (block(1, 0), block(2, 0));
    let mut voter = fourth();
    let backed = [0, 1, 2].map(|from| (from, message(0, Said::First(Some(old), None))));
    voter.handed(&backed, &Any);
    voter.heard(0, message(1, Said::First(None, None)), &Any);
    let acts = voter.heard(1, message(1, Said::Proposal(old, Some(0))), &Any);
    let named = message(1, Said::First(Some(old), Some(0)));
    assert_eq!(acts, [Act::Wait(1, Step::First), Act::Say(named)]);
    // A round that is no earlier one is no cause.
    let mut voter = fourth();
    let now = [0, 1, 2].map(|from| (from, message(0, Said::First(Some(new), None))));
    voter.handed(&now, &Any);
    assert_eq!(voter.heard(0, message(0, Said::Proposal(new, Some(0))), &Any), []);
}

/// A proposal handed on among the votes is not taken in: its block may not be here yet, a voter that judged it then
/// would vote for none, and the proposal as heard later, with its block, would count for nothing.
#[test]
fn a_handed_proposal_is_not_taken() {
    struct Known(Cell<bool>);
    impl Judge for Known {
        fn fresh(&self, _: &Id, _: u32) -> bool {
            self.0.get()
        }
    }
    let (judge, made) = (Known(Cell::new(false)), block(1, 0));
    let proposal = message(0, Said::Proposal(made, None));
    let mut voter = fourth();
    let acts = voter.handed(&[(0, proposal)], &judge);
    judge.0.set(true);
    let later = voter.heard(0, proposal, &judge);
    assert_eq!([acts, later].concat(), [Act::Say(message(0, Said::First(Some(made), None)))]);
}

/// One of four says nothing and hands each honest proposal on to the others before its block comes. The first round
/// still decides.
#[test]
fn handing_proposals_on_early_does_not_stop_the_votes() {
    struct Have(Cell<Option<Id>>);
    impl Judge for Have {
        fn fresh(&self, block: &Id, _: u32) -> bool {
            self.0.get() == Some(*block)
        }
    }
    let judges = [(); 3].map(|()| Have(Cell::new(None)));
    let (mut voters, mut todo, mut waits) = (Vec::new(), VecDeque::new(), Vec::new());
    for me in 0..3 {
        let (voter, acts) = Decision::new(vec![1; 4], me, &[]);
        voters.push(voter);
        todo.extend(acts.into_iter().map(|act| (me, act)));
    }
    for _ in 0..40 {
        while let Some((me, act)) = todo.pop_front() {
            let mut out = Vec::new();
            match act {
                Act::Propose => {
                    let made = block(1, u64::from(voters[me].round));
                    judges[me].0.set(Some(made));
                    out.push((me, voters[me].propose(made, &judges[me])));
                }
                Act::Say(said) => {
                    for to in (0..3).filter(|&to| to != me) {
                        if let Said::Proposal(made, _) = said.said {
                            out.push((to, voters[to].handed(&[(me, said)], &judges[to])));
                            judges[to].0.set(Some(made));
                        }
                        out.push((to, voters[to].heard(me, said, &judges[to])));
                    }
                }
                Act::Wait(round, step) => waits.push((me, round, step)),
                Act::Final(made) => return assert_eq!(made, block(1, 0)),
            }
            for (who, acts) in out {
                todo.extend(acts.into_iter().map(|act| (who, act)));
            }
        }
        for (me, round, step) in std::mem::take(&mut waits) {
            let acts = voters[me].waited(round, step, &judges[me]);
            todo.extend(acts.into_iter().map(|act| (me, act)));
        }
    }
    panic!("no block became final in 40 rounds of waits");
}
