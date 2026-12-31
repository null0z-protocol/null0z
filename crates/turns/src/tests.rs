use super::kept::APART;
use super::known::{KEPT, Known};
use super::*;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::thread;
use std::time::Duration;

const ANCHOR: Anchor = Anchor { height: 1_000, time: 5_000_003 };

fn header(difficulty: u64, time: u64) -> Header {
    let none = [0; 64];
    Header {
        version: 1,
        height: 1,
        prev: none,
        time,
        difficulty,
        tree: none,
        state: none,
        last: none,
        txs: none,
        nonce: 0,
    }
}

#[test]
fn a_block_s_kind_is_in_its_header() {
    assert_eq!(kind(&header(0, 50_000), 0), Kind::Relayed, "whatever its time");
    // After a relay's block, and after a mined one, as the last is when relays begin.
    for (difficulty, wait) in [(0, ALONE), (1, MINED)] {
        let after = |last: u64, time: u64| kind(&header(1, time), opens(Some(&header(difficulty, last))));
        assert_eq!(after(10_000, 10_000 + wait - 1), Kind::Ticket);
        assert_eq!(after(10_000, 10_000 + wait), Kind::Back);
        assert_eq!(after(10_000, 9_000), Kind::Ticket, "a mined block's time may lie before");
        assert_eq!(after(u64::MAX - 1, u64::MAX - 1), Kind::Ticket);
    }
    assert_eq!(kind(&header(1, 1), opens(None)), Kind::Back, "one that names none");
    assert!(!chain::meets(&[0; 32], 0), "no work makes a mined block of difficulty 0");
}

#[test]
fn a_block_is_taken_in_its_turn_and_the_one_after() {
    let time = 200 * TURN;
    let taken: Vec<u64> = (0..400 * TURN).filter(|now| timely(time, *now)).collect();
    assert_eq!((taken[0], taken[taken.len() - 1]), (time - AHEAD, time + 2 * TURN - 1));
    assert_eq!(taken.len() as u64, AHEAD + 2 * TURN, "and all between");
}

#[test]
fn relays_blocks_come_one_a_turn() {
    let turn = 100 * TURN;
    assert!(begins(101 * TURN, turn) && !begins(100 * TURN, turn) && !begins(99 * TURN, turn));
    assert!(TURN == 1 || !begins(101 * TURN + 1, turn), "a time that is no turn's start");
}

#[test]
fn a_mined_block_dated_ahead_takes_no_relays_block_ahead_and_holds_none_up() {
    let now = 1_000 * TURN;
    let mined = now + chain::FUTURE_LIMIT;
    // Every time a relay takes at `now`, on the mined block and on a relay's block upon it.
    let most = (0..mined + 2 * TURN).filter(|time| begins(*time, 0) && timely(*time, now)).max().unwrap();
    assert_eq!(most, (now + AHEAD) / TURN * TURN, "the turn that runs, and none by the mined block's time");
    assert!((0..mined + 2 * TURN).all(|time| !(begins(time, most) && timely(time, now))));
    // Twenty relays' blocks on it, one a turn: time and height stay with the clock.
    let anchor = Anchor { height: 1_000, time: now - now % TARGET };
    let (mut before, mut height) = (0, anchor.step(1_000, mined));
    for turn in 0..20 {
        let now = now + turn * TURN;
        let time = (0..now + chain::FUTURE_LIMIT + 2 * TURN).filter(|time| begins(*time, before) && timely(*time, now));
        let time = time.max().unwrap();
        assert!(time <= now + AHEAD, "turn {turn}");
        let step = anchor.step(height, time);
        assert_eq!(step, height.max(anchor.step(1_000, time)), "the mined block's height until the clock is there");
        (before, height) = (time, step);
    }
}

/// Five minutes are nine rounds of the longest waits whose relay is silent, one after another.
#[test]
fn a_miner_that_dates_a_block_as_far_ahead_as_it_may_leaves_the_relays_five_minutes() {
    const { assert!(TARGET < 60 || ALONE >= chain::FUTURE_LIMIT + 300) };
    const { assert!(MINED > ALONE) };
}

/// One that names an older block than the last is of that kind by its header, and no relay that knows the last votes.
#[test]
fn a_mined_block_with_payments_is_voted_by_the_voter_s_own_last_final_block() {
    let [older, last] = [10_000, 10_000 + ALONE].map(|time| header(0, time));
    let block = header(1, last.time + 1);
    assert_eq!(kind(&block, opens(Some(&older))), Kind::Back);
    assert!(block.time < opens(Some(&last)));
}

#[test]
fn steps_go_on_from_the_anchor_and_never_back() {
    assert_eq!(ANCHOR.step(1_000, ANCHOR.time + TARGET - 1), 1_000);
    assert_eq!(ANCHOR.step(1_000, ANCHOR.time + TARGET), 1_001);
    assert_eq!(ANCHOR.step(1_001, ANCHOR.time + 9 * TARGET), 1_009, "steps with no block are passed");
    assert_eq!(ANCHOR.step(1_009, ANCHOR.time + 2 * TARGET), 1_009);
    assert_eq!(ANCHOR.step(1_009, 0), 1_009);
    assert_eq!(Anchor { height: u64::MAX, time: 0 }.step(0, u64::MAX), u64::MAX);
}

#[test]
#[expect(clippy::cast_precision_loss, reason = "counts far below 2^52")]
fn relays_propose_by_their_coins_and_each_once_before_any_again() {
    let (coins, runs) = ([10, 20, 30, 40], 20_000u64);
    let mut first = [0u64; 4];
    for number in 0..runs {
        let order = order(&[7; 64], number, &coins);
        let mut all = order.clone();
        all.sort_unstable();
        assert_eq!(all, [0, 1, 2, 3]);
        first[order[0]] += 1;
    }
    for (first, coins) in first.iter().zip(coins) {
        assert!((*first as f64 / runs as f64 - coins as f64 / 100.0).abs() < 0.015, "{first} of {runs} for {coins}%");
    }
    assert_ne!(order(&[7; 64], 1, &[5; 40]), order(&[8; 64], 1, &[5; 40]), "by the value");
    assert_eq!(order(&[7; 64], 1, &[0, 5, 0]), [1], "who has no coins proposes nothing");
    assert_eq!(order(&[7; 64], 1, &[]), [] as [usize; 0]);
    assert_eq!(order(&[7; 64], 1, &[u64::MAX; 3]).len(), 3, "no sum overflows");
}

#[test]
#[expect(clippy::cast_precision_loss, reason = "counts far below 2^52")]
fn a_place_falls_on_each_relay_by_its_coins() {
    let held = (0..20_000).filter(|place| holder(&[3; 64], *place, &[1, 0, 3]) == Some(2)).count();
    assert!((held as f64 / 20_000.0 - 0.75).abs() < 0.015, "{held}");
    assert!((0..1_000).all(|place| holder(&[3; 64], place, &[1, 0, 3]) != Some(1)));
    assert_eq!(holder(&[3; 64], 0, &[0, 0]), None);
}

#[test]
fn a_link_is_good_for_its_own_place_alone() {
    let name = [1; 32];
    let chain = chain_of(&name, [2; 64]);
    let new = Links::new((chain[0], 0), 50);
    let at = |place: u64| &chain[usize::try_from(place - 49).unwrap()];
    let (mut links, known) = (new.clone(), Known::default());
    assert!(!links.take(&name, 49, at(49), &known), "before its first place, not even its end");
    assert!(!links.take(&name, 52, at(51), &known) && !links.take(&name, 51, at(52), &known), "another place's");
    assert!(!links.take(&[9; 32], 51, at(51), &known), "another relay's");
    assert_eq!(links, new, "one refused changes nothing");
    assert!(links.take(&name, 51, at(51), &known), "a place of its own passed over");
    assert!(
        !links.take(&name, 51, at(51), &known) && !links.take(&name, 50, at(50), &known),
        "none twice, none before"
    );
    assert!(links.take(&name, 90, at(90), &known));
}

#[test]
fn a_chain_has_as_many_links_as_it_says_and_the_last_is_its_seed() {
    let (name, seed, known) = ([1; 32], [2; 64], Known::default());
    let before = link(&name, &seed, LINKS - 1);
    assert_eq!((*link(&name, &seed, LINKS), *before), (seed, above(&name, &seed)));
    let (end, mut links) = (50 + LINKS - 1, Links { from: 50, until: 0, last: (LINKS - 1, *before) });
    assert!(links.take(&name, end, &seed, &known));
    assert_eq!([end, end + 1].map(|place| links.down(place)), [Some(LINKS), None]);
}

/// The last link inside the bound, and the first outside it, for which nothing is hashed.
#[test]
fn a_link_further_below_the_last_one_shown_than_the_bound_is_none_and_costs_no_hash() {
    let (name, outside, known) = ([1; 32], [2; 64], Known::default());
    let inside = above(&name, &outside);
    let end = *hashed(&name, &inside, SILENT);
    let (mut links, place) = (Links::new((end, 0), 50), 50 + SILENT);
    assert!(links.down(place).is_none() && !links.take(&name, place, &outside, &known));
    let mut first = false;
    known.leads((name, outside, SILENT + 1, end), || {
        first = true;
        true
    });
    assert!(first, "nobody asked before what it leads to");
    assert!(!links.take(&name, place, &outside, &known), "whatever it leads to");
    assert!(links.take(&name, place - 1, &inside, &known));
    assert!(links.take(&name, place, &outside, &known), "it is counted from the last one shown");
}

#[test]
fn the_links_a_relay_keeps_give_every_link_of_its_chain() {
    let (name, seed) = ([1; 32], [2; 64]);
    let ups = [0, 1, APART - 1, APART, APART + 1, 3 * APART - 1, 3 * APART, 3 * APART + 4];
    for all in [0, 5, 3 * APART, 3 * APART + 5] {
        let kept = Kept::of(&name, &seed, all);
        for down in ups.iter().filter(|up| **up <= LINKS).map(|up| LINKS - up) {
            assert!(*kept.link(&name, down) == *link(&name, &seed, down), "{down} below the end");
        }
    }
}

/// Runs the draw on for `places` places, a link for each but those `empty` names, and gives each step's value.
fn drawn(places: u64, empty: impl Fn(u64) -> bool) -> Vec<(u64, Digest)> {
    let (mut draw, mut read) = (Draw::new(&ANCHOR, [0; 64]), vec![]);
    for place in 0..places {
        assert_eq!(draw.open(&ANCHOR, ANCHOR.due(place) - 1), None);
        assert_eq!(draw.open(&ANCHOR, ANCHOR.due(place)), Some(place));
        assert_eq!(draw.open(&ANCHOR, u64::MAX), Some(place), "one at a time, however late");
        let link = [u8::try_from(place % 251).unwrap(); 64];
        let steps = draw.settle(&ANCHOR, (!empty(place)).then_some(&link));
        read.extend(steps.map(|step| (step, *draw.value())));
    }
    read
}

#[test]
fn every_step_has_one_value_and_it_is_there_from_the_sixth_after_it() {
    let read = drawn(40 * EPOCH.min(20), |_| false);
    assert!(
        read.iter().map(|(step, _)| *step).eq(ANCHOR.height + 1..ANCHOR.height + 1 + read.len() as u64),
        "in order"
    );
    for (step, _) in &read {
        let (begins, place) = (ANCHOR.time + (step - ANCHOR.height) * TARGET, ANCHOR.reads(*step));
        // Exactly `PLACES` lie between the last place due before the step and the one read, that one among them.
        let last = |known| ANCHOR.due(known) < begins && ANCHOR.due(known + 1) >= begins;
        assert!(place.checked_sub(PLACES).is_none_or(last), "{step}");
        if TARGET == 300 {
            assert!(ANCHOR.due(place) < begins + 6 * TARGET, "settled before the sixth step after it");
        }
    }
}

#[test]
fn a_step_whose_place_is_empty_is_read_at_the_next_link_and_what_is_read_stays() {
    let at = ANCHOR.reads(ANCHOR.height + 3);
    let (all, gap) = (drawn(at + 60, |_| false), drawn(at + 60, |place| (at..at + 7).contains(&place)));
    let of = |read: &[(u64, Digest)], step: u64| read.iter().find(|(at, _)| *at == step).unwrap().1;
    assert_eq!(of(&all, ANCHOR.height + 1), of(&gap, ANCHOR.height + 1), "settled before the gap");
    assert_ne!(of(&all, ANCHOR.height + 3), of(&gap, ANCHOR.height + 3));
    // All steps that fell in the gap have the value after the first link behind it: no silence leaves a value known
    // before to be read.
    let behind = |step: &u64| (at..=at + 7).contains(&ANCHOR.reads(*step));
    let values: Vec<_> = gap.iter().filter(|(step, _)| behind(step)).map(|(_, value)| value).collect();
    assert!(!values.is_empty() && values.iter().all(|value| *value == values[0]));
}

#[test]
fn a_link_moves_who_proposes_only_thirty_places_on() {
    let (mut shown, mut kept) = (Draw::new(&ANCHOR, [0; 64]), Draw::new(&ANCHOR, [0; 64]));
    let mut values = vec![*shown.value()];
    // One relay shows its link for the first place or keeps it back; all others show theirs.
    shown.settle(&ANCHOR, Some(&[9; 64]));
    kept.settle(&ANCHOR, None);
    values.push(*shown.value());
    for place in 1..2 * PLACES {
        assert_eq!(shown.lagged(), &values[usize::try_from(place.saturating_sub(PLACES)).unwrap()], "{place}");
        assert_eq!(shown.lagged() == kept.lagged(), place <= PLACES, "{place}");
        let link = [u8::try_from(place).unwrap(); 64];
        shown.settle(&ANCHOR, Some(&link));
        kept.settle(&ANCHOR, Some(&link));
        values.push(*shown.value());
    }
}

#[test]
fn each_epoch_is_drawn_an_epoch_before_it_begins() {
    let mut draw = Draw::new(&ANCHOR, [0; 64]);
    assert_eq!(draw.draws(), None, "the first two at the anchor");
    let mut epochs = vec![];
    for place in 0..3 * EPOCH {
        draw.settle(&ANCHOR, None);
        if let Some(epoch) = draw.draws() {
            assert_eq!(epoch * EPOCH, place + 1 + EPOCH, "a whole epoch of places before its first");
            epochs.push(epoch);
        }
    }
    assert_eq!(epochs, [2, 3, 4]);
}

#[test]
fn a_change_of_coins_counts_sixty_places_later_and_moves_no_draw_before() {
    let [a, b, c] = [[1; 32], [2; 32], [3; 32]];
    let list = vec![(a, 50), (b, 30), (c, 20)];
    let mut voters = Voters::new(list.clone());
    (0..100).for_each(|_| voters.settle(list.clone()));
    let value = [7; 64];
    let drawn = |voters: &Voters| {
        let coins: Vec<u64> = voters.counted().iter().map(|(_, coins)| *coins).collect();
        ((0..50).map(|place| holder(&value, place, &coins)).collect::<Vec<_>>(), order(&value, 9, &coins))
    };
    let before = drawn(&voters);
    // Paid to a bond's address, a cut, a bond revoked, one posted under a name that comes first.
    for after in [
        vec![(a, 50), (b, 31), (c, 20)],
        vec![(a, 50), (b, 30), (c, 0)],
        vec![(a, 50), (c, 20)],
        vec![([0; 32], 40), (a, 50), (b, 30), (c, 20)],
    ] {
        let mut voters = voters.clone();
        for _ in 0..STOOD {
            voters.settle(after.clone());
            assert!(voters.counted() == list && drawn(&voters) == before);
        }
        voters.settle(after.clone());
        assert_eq!(voters.counted(), after, "one place more and it counts");
    }
}

#[test]
fn the_anchors_voters_count_until_sixty_places_are_settled() {
    let list = |coins| vec![([1; 32], coins)];
    let mut voters = Voters::new(list(1_000));
    assert_eq!(voters.counted(), list(1_000));
    for place in 0..STOOD {
        voters.settle(list(place));
        assert_eq!(voters.counted(), list(1_000), "place {place}");
    }
    voters.settle(list(STOOD));
    assert_eq!(voters.counted(), list(0), "those that stood after place 0");
}

/// The upper links of a relay's chain, its end first, as many as a test has places for: `seed` is the lowest of them.
fn chain_of(name: &[u8; 32], seed: Link) -> Vec<Link> {
    let mut links = vec![seed];
    for _ in 0..LINKS.min(5 * EPOCH.max(100)) {
        links.push(above(name, &links[links.len() - 1]));
    }
    links.reverse();
    links
}

/// A block that settles the next place, or that comes before it is due, on `course`: the course is then checked to open
/// as it was saved and to go back as it was.
fn settles(course: &mut Course, time: u64, link: Option<&Link>, now: &[Voter]) -> Range<u64> {
    let (old, number) = (course.clone(), course.step + 1);
    let (settling, mut before) = (course.settling(time, link).unwrap(), course.before());
    while course.step < course.step(time) {
        course.pass(number);
    }
    let read = course.take((Some(time), course.mined()), settling, now.to_vec(), &mut before);
    if course.draw().place() < 3 * STOOD || course.draw().place() % EPOCH < 2 {
        assert_eq!(Course::decode(&mut &course.encode()[..]).as_ref(), Some(&*course));
        let mut undone = course.clone();
        undone.undo(Before::decode(&mut &before.encode()[..]).unwrap());
        assert_eq!(undone, old, "place {}", old.draw().place());
    }
    read
}

#[test]
fn a_course_goes_on_and_back_and_forgets_a_relay_once_it_has_no_place_left() {
    let (one, two) = (([1; 32], 300), ([2; 32], 100));
    let chains = [one.0, two.0].map(|name| (name, chain_of(&name, [name[0]; 64])));
    let ends = chains.iter().map(|(name, links)| (*name, (links[0], 0))).collect();
    let mut course = Course::new(ANCHOR, [9; 64], [8; 64], vec![one, two], ends);
    assert!(settles(&mut course, (ANCHOR.time + 1).next_multiple_of(TURN), None, &[one, two]).is_empty());
    assert_eq!(course.draw().place(), 0, "none is due yet");
    // She is listed for `STOOD` places after her bond. The last epoch that began by then has her in the draw of the next,
    // and she is forgotten once that is over.
    let gone = ((5 + STOOD) / EPOCH + 2) * EPOCH;
    let (mut unread, mut hers) = (ANCHOR.height + 1, [0; 3]);
    for place in 0..=gone {
        let time = ANCHOR.due(place).next_multiple_of(TURN);
        let (open, by) = course.open(time).unwrap();
        let (name, links) = chains.iter().find(|(name, _)| Some(*name) == by).unwrap();
        assert_eq!(open, place);
        let part = if place < gone { (place / EPOCH).min(1) } else { 2 };
        hers[usize::try_from(part).unwrap()] += u64::from(*name == two.0);
        let link = links[usize::try_from(course.down(name, place).unwrap()).unwrap()];
        assert!(course.settling(time, Some(&[7; 64])).is_none());
        assert!(course.settling(ANCHOR.due(place) - 1, Some(&link)).is_none(), "before the place is open");
        // Relay two gives its bond up at the sixth place.
        let now = if place < 5 { &[one, two][..] } else { &[one] };
        let read = settles(&mut course, time, (place % 7 != 3).then_some(&link), now);
        assert_eq!(read.start, unread, "every step's value once and in order");
        unread = read.end;
        assert_eq!(course.lists(&two.0), place < 5 + STOOD);
        assert_eq!(course.voters().len(), if place < 5 + STOOD { 2 } else { 1 });
        assert_eq!(course.down(&two.0, gone + 1).is_some(), place + 1 < gone, "known at place {place}");
    }
    assert!(hers[0] > 0 && hers[1] > 0, "the first two epochs are drawn at the anchor");
    assert_eq!(hers[2], 0);
}

#[test]
fn a_block_s_number_says_its_step() {
    let mut course = Course::new(ANCHOR, [9; 64], [8; 64], vec![], vec![]);
    let mut steps: Vec<u64> = (0..=ANCHOR.height).collect();
    for after in [0, 0, 3, 0, 1, 0, 0, 12] {
        for _ in 0..after {
            course.pass(steps.len() as u64);
        }
        steps.push(course.step);
    }
    assert_eq!(steps[steps.len() - 1], ANCHOR.height + 16);
    assert!((0..).zip(&steps).all(|(number, step)| course.of(number) == *step));
}

/// Takes the block that is `number`th after so many `steps`, a relay's `own` or a mined one, which settles no place.
/// Returns what it changed.
fn passes(course: &mut Course, steps: u64, number: u64, own: bool) -> Before {
    let (mut before, turn) = (course.before(), own.then_some(course.turn() + TURN));
    (0..steps).for_each(|_| course.pass(number));
    course.take((turn, course.mined()), Settling::closed(), vec![], &mut before);
    before
}

/// Whether `course` knows the `step` of the block that is `number`th, or says a later one that is itself so long ago
/// that a vote is punished no more.
fn known(course: &Course, number: u64, step: u64) -> bool {
    let said = course.of(number);
    said == step || said > step && said + money::HOLD < course.step
}

/// With two blocks in each.
#[test]
fn a_year_of_steps_leaves_a_course_as_long_as_those_a_vote_is_punished_for() {
    let mut course = Course::new(ANCHOR, [9; 64], [8; 64], vec![], vec![]);
    let (full, year, mut long) = (money::HOLD + 1, 365 * 24 * 3_600 / TARGET, vec![]);
    for step in 1..=year {
        for passed in [1, 0] {
            passes(&mut course, passed, ANCHOR.height + 2 * step - passed, true);
        }
        if step == full || step == year {
            long.push(course.encode().len());
        }
    }
    assert!(long.len() == 2 && long[0] == long[1], "{long:?}");
    assert!((1..=2 * year).all(|at| known(&course, ANCHOR.height + at, ANCHOR.height + at.div_ceil(2))));
}

/// Among them gaps longer than a vote is punished for, before a relay's block and before mined ones.
#[test]
fn a_relay_s_block_lets_steps_go_and_gives_them_back_and_a_mined_one_lets_none_go() {
    let (mut course, hold) = (Course::new(ANCHOR, [9; 64], [8; 64], vec![], vec![]), money::HOLD);
    let (relays, more) =
        ([0, 1, 1, hold - 2, 1, 1, 0, 1].map(|after| (after, true)), [(1, true), (2 * hold, true), (1, true)]);
    let mined = [0, 3, hold + 5, 1].map(|after| (after, false));
    let (mut steps, mut last) = (vec![ANCHOR.height], (ANCHOR.height, ANCHOR.height));
    for (after, own) in relays.into_iter().chain(mined).chain(more) {
        let (was, number) = (course.clone(), ANCHOR.height + steps.len() as u64);
        let before = passes(&mut course, after, number, own);
        steps.push(course.step);
        if own {
            last = (number, course.step);
        }
        assert!((ANCHOR.height..).zip(&steps).all(|(number, step)| known(&course, number, *step)), "{number}");
        assert_eq!(course.of(last.0), last.1, "the relays' last, which is final, at {number}");
        let kept = (was.begun.len() as u64 + after).min(if own { hold + 1 } else { u64::MAX });
        assert_eq!(course.begun.len() as u64, kept, "at {number}");
        assert_eq!(Course::decode(&mut &course.encode()[..]).as_ref(), Some(&course));
        let mut undone = course.clone();
        undone.undo(Before::decode(&mut &before.encode()[..]).unwrap());
        assert!(undone == was, "without {number}");
    }
}

#[test]
fn a_new_chain_counts_from_the_first_epoch_not_drawn_and_the_ones_before_it_until_then() {
    let one = ([1; 32], 300);
    let chains = [1, 2, 3, 4, 5].map(|seed| chain_of(&one.0, [seed; 64]));
    let mut course = Course::new(ANCHOR, [9; 64], [8; 64], vec![one], vec![(one.0, (chains[0][0], 0))]);
    // At which place a word brings each of the others, and which counts in each epoch: the third gives way to none, the
    // second to it, and the last comes in the very block that settles the last place before a draw.
    let words = [(5, 1), (7, 2), (EPOCH + 3, 3), (2 * EPOCH, 4)];
    let counts = [0, 0, 2, 3, 4];
    for place in 0..4 * EPOCH + 3 {
        for (_, chain) in words.iter().filter(|(at, _)| *at == place) {
            let (was, mut before) = (course.clone(), course.before());
            course.joins(one.0, (chains[*chain][0], *chain as u64), &mut before);
            assert!(course.links[&one.0].len() <= 3, "one that counts, the next epoch's and one after");
            let mut undone = course.clone();
            undone.undo(Before::decode(&mut &before.encode()[..]).unwrap());
            assert!(undone == was && Course::decode(&mut &course.encode()[..]).unwrap() == course);
        }
        let (time, now) = (ANCHOR.due(place).next_multiple_of(TURN), counts[usize::try_from(place / EPOCH).unwrap()]);
        assert_eq!(course.until(&one.0, place), Some(now as u64));
        let down = usize::try_from(course.down(&one.0, place).unwrap()).unwrap();
        for (at, chain) in chains.iter().enumerate() {
            let fits = [down, 1].map(|down| course.settling(time, Some(&chain[down])).is_some());
            assert_eq!(fits, [at == now, at == now && down == 1], "chain {at} at place {place}");
        }
        settles(&mut course, time, Some(&chains[now][down]), &[one]);
    }
}

#[test]
fn a_step_s_room_is_dealt_out_over_its_turns() {
    let all = TARGET / TURN;
    for whole in [TARGET, 20_000_000, 40_000_001] {
        assert_eq!(room(whole, 1_000, 1_000 + TURN), whole / all, "one turn's");
        assert_eq!(room(whole, 1_000, 900), whole / all, "after a mined block dated ahead too");
        assert_eq!(room(whole, 1_000, 1_000 + TARGET), whole);
        assert_eq!(room(whole, 1_000, u64::MAX), whole, "a step's at most");
        let dealt: u64 = (0..all).map(|_| room(whole, 0, TURN)).sum();
        assert!(dealt <= whole && whole - dealt < all);
    }
}

/// Threads at once and one after another, each with a copy of what is known.
#[test]
fn a_link_is_hashed_once_however_often_it_comes_and_the_oldest_is_let_go() {
    let (known, hashed) = (Known::default(), AtomicU64::new(0));
    let asks = |n: u8, leads: bool| {
        known.clone().leads(([1; 32], [n; 64], 5, [9; 64]), || {
            thread::sleep(Duration::from_millis(10));
            hashed.fetch_add(1, Relaxed);
            leads
        })
    };
    thread::scope(|all| {
        for _ in 0..8 {
            all.spawn(|| assert!(asks(0, true)));
        }
    });
    assert!(asks(0, false) && hashed.load(Relaxed) == 1, "what it came to the first time");
    assert!(!asks(1, false) && !asks(1, true) && hashed.load(Relaxed) == 2, "a false one too");
    let more = u8::try_from(KEPT).unwrap();
    assert!((2..=more).all(|n| asks(n, true)) && hashed.load(Relaxed) == u64::from(more) + 1);
    assert!(!asks(1, true) && hashed.load(Relaxed) == u64::from(more) + 1, "as many as are kept");
    assert!(asks(0, true) && hashed.load(Relaxed) == u64::from(more) + 2, "and the first is hashed anew");
}

#[test]
fn a_link_fits_before_its_place_is_open_and_no_other_place_s_does() {
    let (one, two) = (([1; 32], 300), ([2; 32], 100));
    let chains = [one.0, two.0].map(|name| (name, chain_of(&name, [name[0]; 64])));
    let ends = chains.iter().map(|(name, links)| (*name, (links[0], 0))).collect();
    let mut course = Course::new(ANCHOR, [9; 64], [8; 64], vec![one, two], ends);
    let link = |course: &Course, place: u64| {
        let name = course.whose(place).unwrap();
        let (_, links) = chains.iter().find(|(of, _)| *of == name).unwrap();
        links[usize::try_from(course.down(&name, place).unwrap()).unwrap()]
    };
    for place in [EPOCH - 2, EPOCH - 1, EPOCH, EPOCH + 1] {
        while course.draw().place() < place {
            let (at, next) = (course.draw().place(), ANCHOR.due(course.draw().place()).next_multiple_of(TURN));
            let shown = (at % 3 > 0).then(|| link(&course, at));
            settles(&mut course, next, shown.as_ref(), &[one, two]);
        }
        for ahead in 0..3 {
            let next = link(&course, place + ahead);
            let other = link(&course, place + ahead + 1);
            assert!(course.fits(place + ahead, &next) && !course.fits(place + ahead, &other), "{ahead} from {place}");
        }
        assert!(!course.fits(place - 1, &link(&course, place)), "settled");
    }
}
