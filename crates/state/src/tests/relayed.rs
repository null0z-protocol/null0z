//! Blocks once relays make them: steps, turns, the rewards that come in, the draw, the time code is told, names and
//! their window, room and fees. The switch is wherever a test makes it.

use super::*;
use coinbase::wrong::{Votes, voted};
use finality::{Message, Said::First};
use turns::{EPOCH, LINKS, Link, SILENT, STOOD, TURN};

/// The relays of the tests: the seeds of their identities.
const RELAYS: [[u8; 32]; 2] = [[21; 32], [22; 32]];

fn name(relay: usize) -> [u8; 32] {
    keys::node_name(keys::Identity::new(RELAYS[relay]).key())
}

/// The upper links of a relay's chain, its end first: each is hashed once.
fn links(relay: usize) -> &'static [Link] {
    static LINKS_OF: std::sync::LazyLock<[Vec<Link>; 2]> =
        std::sync::LazyLock::new(|| [0, 1].map(|relay| chained(relay, u8::try_from(relay).unwrap())));
    &LINKS_OF[relay]
}

/// Those of the chain whose lowest link that the tests have a place for is made of `seed`.
fn chained(relay: usize, seed: u8) -> Vec<Link> {
    let (name, mut links) = (name(relay), vec![[seed; 64]]);
    for _ in 0..LINKS.min(5 * EPOCH.max(400)) {
        links.push(hash(Tag::PlaceLink, &[&name, &links[links.len() - 1]]));
    }
    links.reverse();
    links
}

/// `tx` with the bond of `relay`, whose word carries the end of its links.
fn bonds(tx: Tx, relay: usize, value: u64) -> Tx {
    let mut tx = posts(tx, RELAYS[relay], value);
    if let Some(tx::Bond::Post { claim, .. }) = &mut tx.bond {
        let (identity, owner) = (keys::Identity::new(RELAYS[relay]), keys::t_address(t_keys(0)));
        *claim = tx::Claim::linked(&identity, &owner, claim.until, Some(links(relay)[0]), [1; 32]);
    }
    tx.own(t_keys(0), [2; 32]);
    tx
}

/// A chain on which relays vote, two of them registered, and 100 coins at address 0: relays make the blocks after its
/// last.
fn switched() -> (State, Digest) {
    static MADE: std::sync::LazyLock<(State, Digest)> = std::sync::LazyLock::new(|| {
        let (mut state, coins) = funded();
        for relay in 0..2 {
            let posting = bonds(unshield(&state, 11 + 2 * u8::try_from(relay).unwrap(), vec![], 1), relay, money::BOND);
            next(&mut state, vec![posting]).unwrap();
        }
        let left = VOTES_FROM + 3 - state.height();
        grow(&mut state, left);
        state.switch();
        (state, coins)
    });
    MADE.clone()
}

/// The time of the turn `turns` after the last block's.
fn turn(state: &State, turns: u64) -> u64 {
    (state.history.back().unwrap().0 / TURN + turns) * TURN
}

/// A mined block that carries its reward alone, `at` places above the last whose reward came in, on `prev`.
fn mined(state: &State, prev: Option<&Block>, time: u64) -> Block {
    let (last, id) = state.course().unwrap().mined();
    let (height, prev) = prev.map_or((last + 1, id), |prev| (prev.header.height + 1, prev.header.id()));
    let coinbase = coinbase::pay(height, &[(MINER_ADDRESS.clone(), money::reward(height))], [1; 32]);
    let zero = [0; 64];
    let header = Header {
        version: VERSION,
        height,
        prev,
        time,
        difficulty: 1,
        tree: zero,
        state: zero,
        last: state.tip(),
        txs: zero,
        nonce: 0,
    };
    let mut b = Block {
        header,
        coinbase,
        reports: vec![],
        wrongs: vec![],
        txs: vec![],
        merge: vec![],
        results: vec![],
        link: None,
    };
    b.header.txs = b.txs_root();
    b
}

/// `count` of them, one on the other, each `apart` seconds after the one before.
fn several(state: &State, count: usize, time: u64, apart: u64) -> Vec<Block> {
    let mut all: Vec<Block> = vec![];
    for n in 0..count as u64 {
        let one = mined(state, all.last(), time + n * apart);
        all.push(one);
    }
    all
}

fn refs(mined: &[Block]) -> Vec<&Block> {
    mined.iter().collect()
}

/// The link of the place open at `time`, if a relay of the tests has it.
fn link(state: &State, time: u64) -> Option<Link> {
    let course = state.course().unwrap();
    let (place, by) = course.open(time)?;
    let relay = (0..2).find(|relay| by == Some(name(*relay)))?;
    Some(links(relay)[usize::try_from(course.down(&by?, place)?).unwrap()])
}

/// A relay's block of this `time` with `txs`, `link` and what `mined` brings in.
fn made(state: &mut State, time: u64, txs: Vec<Tx>, link: Option<Link>, mined: &[Block]) -> Block {
    let last = mined.last().map_or(state.course().unwrap().mined().1, |mined| mined.header.id());
    let zero = [0; 64];
    let header = Header {
        version: VERSION,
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
    let mut b = Block { header, coinbase, reports: vec![], wrongs: vec![], txs, merge: vec![], results: vec![], link };
    let before = state.clone();
    state.completes(&mut b, &Machine::here()).unwrap();
    assert!(*state == before, "whoever makes a block leaves the state as it was");
    b
}

fn try_on(state: &mut State, b: &Block, mined: &[Block]) -> Result<Undo, Reject> {
    state.relayed(b, &refs(mined), b.header.time, |_| true, &Machine::here())
}

/// Why `b` is refused, which must leave the state as it was.
fn refused(state: &State, b: &Block, mined: &[Block]) -> Reject {
    let mut tried = state.clone();
    let reject = try_on(&mut tried, b, mined).err().expect("a refusal");
    assert!(tried == *state, "a refused block changes nothing");
    reject
}

/// What the chain has issued to `state`'s step: each step's treasury and relays' shares, and the rewards that came in.
fn issued(state: &State) -> u64 {
    let steps = (0..=state.height()).map(|height| money::treasury(height) + money::relay_share(height)).sum::<u64>();
    steps + (0..=state.course().unwrap().mined().0).map(money::reward).sum::<u64>()
}

/// Takes the block and checks what must hold after every one: what is saved opens the same, undone it is as before, the
/// coins are those issued, and the time told and the step do not fall.
fn taken(state: &mut State, b: &Block, mined: &[Block]) {
    let before = state.clone();
    let undo = try_on(state, b, mined).unwrap();
    assert!(state.time() >= before.time() && state.height() >= before.height());
    let saved = State::decode(&state.encode()).unwrap();
    assert!(saved == *state && saved.root() == state.root(), "saved");
    let mut undone = state.clone();
    undone.undo(Undo::decode(&undo.encode()).unwrap());
    assert!(undone == before && undone.root() == before.root(), "undone");
    let waits = state.maturing.iter().flat_map(|due| &due.coins).map(|(_, (value, _))| value).sum::<u64>();
    let due = waits + state.relays.returned.iter().map(|ret| ret.value).sum::<u64>() + state.relays.votes.pot;
    let vested = (0..=state.height()).flat_map(coinbase::vested).map(|(_, coin)| coin.value).sum::<u64>();
    let vesting = (0..=state.height()).map(money::treasury).sum::<u64>() - vested;
    let held = inside(state) + state.transparent() + state.relay_pool() + state.bonds().total() + due + vesting;
    assert_eq!(held, issued(state), "the supply at {}", state.height());
}

/// Takes a relay's block of this `time` with `txs`, its place's link if one is open, and what `mined` brings in.
fn relayed(time: u64, state: &mut State, txs: Vec<Tx>, mined: &[Block]) {
    let link = link(state, time);
    let b = made(state, time, txs, link, mined);
    taken(state, &b, mined);
}

#[test]
fn the_last_mined_block_with_payments_is_the_anchor_and_can_be_taken_off_again() {
    let mut state = State::default();
    grow(&mut state, PAID);
    let (before, b) = (state.clone(), block(&state, vec![]));
    let undo = state.apply(&b, &WORK, b.header.time, |_| true, &Machine::here()).unwrap();
    state.switch();
    let course = state.course().unwrap();
    assert_eq!((course.anchor().height, course.anchor().time), (b.header.height, b.header.time));
    assert_eq!((state.height(), course.mined()), (b.header.height, (b.header.height, b.header.id())));
    assert_eq!(state.voted(b.header.height), Some(b.header.height));
    assert_eq!(state.voted(b.header.height + 1), None, "not there yet");
    let on = block(&before, vec![]);
    assert_eq!(apply(&mut state, &on), Err(Reject::Height), "no block as those before is taken any more");
    state.undo(undo);
    assert!(state == before);
}

#[test]
fn a_relay_s_block_is_at_a_turn_and_carries_no_reward_and_its_own_number() {
    let (mut state, _) = switched();
    let time = turn(&state, 1);
    let good = made(&mut state, time, vec![], None, &[]);
    let spoil = |spoil: fn(&mut Block)| {
        let mut b = made(&mut state.clone(), time, vec![], None, &[]);
        spoil(&mut b);
        b.header.txs = b.txs_root();
        refused(&state, &b, &[])
    };
    assert_eq!(good.header.nonce, state.blocks.size());
    assert_eq!(Block::decode(&good.encode()).unwrap().encode(), good.encode());
    assert_eq!(spoil(|b| b.header.nonce += 1), Reject::Height);
    assert_eq!(spoil(|b| b.header.height += 1), Reject::Height);
    if TURN > 1 {
        assert_eq!(spoil(|b| b.header.time += 1), Reject::Time, "no turn's start");
    }
    assert_eq!(spoil(|b| b.header.prev = [1; 64]), Reject::Prev);
    assert_eq!(spoil(|b| b.header.state = [1; 64]), Reject::State);
    assert_eq!(spoil(|b| b.header.tree = [1; 64]), Reject::Tree);
    assert_eq!(spoil(|b| b.header.last = [1; 64]), Reject::Mined);
    assert_eq!(spoil(|b| b.link = Some([1; 64])), Reject::Link, "with no place open");
    let paid = |b: &mut Block| {
        let height = b.header.height;
        b.coinbase = coinbase::pay(height, &[(MINER_ADDRESS.clone(), money::reward(height))], [1; 32]);
    };
    assert_eq!(spoil(paid), Reject::Coinbase);
    taken(&mut state, &good, &[]);
    let again = made(&mut state.clone(), time, vec![], None, &[]);
    assert_eq!(refused(&state, &again, &[]), Reject::Time, "one a turn");
    assert_eq!(state.course().unwrap().turn(), time);
}

#[test]
fn blocks_of_one_step_pass_none_and_the_steps_no_block_came_in_pass_before_the_next() {
    let (mut state, _) = switched();
    let (from, time) = (state.height(), state.history.back().unwrap().0);
    let first = time.next_multiple_of(TURN);
    for at in 0..3 {
        relayed(first + at * TURN, &mut state, vec![], &[]);
        assert_eq!(state.height(), from, "three in the anchor's own step");
    }
    let pool = state.relay_pool();
    relayed((time + 7 * chain::TARGET).next_multiple_of(TURN), &mut state, vec![], &[]);
    assert_eq!(state.height(), from + 7);
    assert_eq!(
        state.relay_pool() - pool,
        (from + 1..=from + 7).map(money::relay_share).sum::<u64>(),
        "each step's own"
    );
    // A block's number and its step: four blocks, the last in the seventh step after the others.
    let steps: Vec<_> = (from..=from + 5).map(|number| state.voted(number)).collect();
    assert_eq!(steps, [Some(from), Some(from), Some(from), Some(from), Some(from + 7), None]);
    // A block whose time lies before the step that runs is in it all the same: steps never go back.
    let back = state.course().unwrap().step(time);
    assert_eq!(back, from + 7);
}

#[test]
fn rewards_come_in_by_their_own_height_and_mature_from_the_step_they_came_in() {
    let (mut state, _) = switched();
    // Two rewards to one address in the open, one block on the other, in one step.
    let (time, t_addr) = (turn(&state, 1), keys::t_address(t_keys(0)));
    let mut two = several(&state, 2, time, 1);
    let mut prev = None;
    for b in &mut two {
        let height = b.header.height;
        b.coinbase = coinbase::mined(height, &coinbase::Miner::Public(t_addr), money::reward(height), [1; 32]);
        b.header.prev = prev.unwrap_or(b.header.prev);
        b.header.txs = b.txs_root();
        prev = Some(b.header.id());
    }
    let ids: Vec<_> = two.iter().flat_map(|b| coinbase::public(&b.coinbase)).map(|(at, _)| at).collect();
    assert_ne!(ids[0], ids[1], "each by its own height");
    relayed(time, &mut state, vec![], &two);
    let (step, due) = (state.height(), coinbase::matures_at(state.height()));
    let waits = state.maturing.iter().filter(|waits| waits.at == due).count();
    assert_eq!(waits, 3, "both from this step, the anchor's own, whose reward waits as long");
    relayed(turn(&state, 1) + (due - step - 1) * chain::TARGET, &mut state, vec![], &[]);
    assert!(ids.iter().all(|(id, index)| state.unspent(id, *index).is_none()), "not before");
    relayed(turn(&state, 1) + chain::TARGET, &mut state, vec![], &[]);
    let both: u64 = two.iter().map(|b| money::reward(b.header.height)).sum();
    let spends = pay(&state, &ids, vec![pays(both - 1, 1)], 1);
    let id = spends.id();
    relayed(turn(&state, 1), &mut state, vec![spends], &[]);
    assert_eq!(state.unspent(&id, 0).map(|(value, _)| value), Some(both - 1), "both spent");
}

#[test]
fn two_rewards_in_notes_that_come_in_at_one_step_are_two_notes_with_nullifiers_of_their_own() {
    let (mut state, _) = switched();
    let (time, nk) = (turn(&state, 1), keys::nk(&MINER));
    let two = several(&state, 2, time, 1);
    let rhos: Vec<_> = two.iter().map(|b| coinbase::rho(b.coinbase.height, 0)).collect();
    assert_ne!(rhos[0], rhos[1]);
    let note = |rho: &Digest| Note { value: 1, thing: note::Thing::NONE, rho: *rho, memo: [0; note::MEMO], lock: None };
    let nullifier = |rho: &Digest| note::nullifier(&note(rho), &nk, &[1; 64]);
    assert_ne!(nullifier(&rhos[0]), nullifier(&rhos[1]));
    let leaves = state.tree().size();
    relayed(time, &mut state, vec![], &two);
    let waits: usize = state.maturing.len();
    relayed(turn(&state, 1) + money::MATURITY * chain::TARGET, &mut state, vec![], &[]);
    assert_eq!((state.maturing.len(), state.tree().size() - leaves), (0, waits as u64), "each a leaf of its own");
}

#[test]
fn a_mined_block_must_stand_on_the_last_that_came_in_and_pay_by_its_own_height() {
    let (mut state, _) = switched();
    let time = turn(&state, 1);
    let good = several(&state, 3, time, 1);
    let old = state.clone();
    let on = |mined: &[Block]| refused(&old, &made(&mut old.clone(), time, vec![], None, mined), mined);
    assert_eq!(on(&good[1..]), Reject::Mined, "one passed over");
    assert_eq!(on(&[mined(&state, Some(&good[0]), time)]), Reject::Mined);
    // One that pays by the step's height, or any but its own.
    let mut wrong = mined(&state, None, time);
    let step = state.height() + 5;
    wrong.coinbase = coinbase::pay(step, &[(MINER_ADDRESS.clone(), money::reward(step))], [1; 32]);
    wrong.header.txs = wrong.txs_root();
    assert_eq!(ticket(&wrong), Err(Reject::Coinbase));
    assert_eq!(on(&[wrong]), Reject::Coinbase, "its rho would be another reward's");
    // One that names others than it brings.
    let b = made(&mut state, time, vec![], None, &good[..2]);
    assert_eq!(refused(&state, &b, &good), Reject::Mined);
    let many = several(&state, turns::TAKEN + 1, time, 1);
    assert_eq!(on(&many), Reject::Mined, "more than one block brings in");
    relayed(time, &mut state, vec![], &many[..turns::TAKEN]);
    let left = &many[turns::TAKEN..];
    relayed(turn(&state, 1), &mut state, vec![], left);
    assert_eq!(state.course().unwrap().mined(), (left[0].header.height, left[0].header.id()));
}

#[test]
fn a_ticket_carries_its_reward_and_nothing_else() {
    let (state, coins) = switched();
    let good = mined(&state, None, turn(&state, 1));
    assert_eq!(ticket(&good), Ok(()));
    let spoil = |spoil: &dyn Fn(&mut Block)| {
        let mut b = mined(&state, None, turn(&state, 1));
        spoil(&mut b);
        b.header.txs = b.txs_root();
        ticket(&b)
    };
    assert_eq!(spoil(&|b| b.txs = vec![pay(&state, &[(coins, 0)], vec![pays(90, 0)], 10)]), Err(Reject::Txs));
    assert_eq!(spoil(&|b| b.header.state = state.root()), Err(Reject::State));
    assert_eq!(spoil(&|b| b.header.tree = [1; 64]), Err(Reject::State));
    let more = |b: &mut Block| {
        let height = b.header.height;
        b.coinbase = coinbase::pay(height, &[(MINER_ADDRESS.clone(), money::reward(height) + 1)], [1; 32]);
    };
    assert_eq!(spoil(&more), Err(Reject::Coinbase), "exactly the subsidy");
    let mut other = mined(&state, None, turn(&state, 1));
    other.coinbase = mined(&state, None, 7).coinbase;
    other.header.txs = [1; 64];
    assert_eq!(ticket(&other), Err(Reject::Txs));
}

/// A mined block that carries payments since relays make none, on `mined`, itself the last of what comes in.
fn back(state: &mut State, mined_before: Vec<Block>, time: u64, txs: Vec<Tx>) -> (Block, Vec<Block>) {
    let mut b = mined(state, mined_before.last(), time);
    b.txs = txs;
    state.completes(&mut b, &Machine::here()).unwrap();
    // Of a block whose reward comes in its header and its coinbase are read.
    let own = Block { header: b.header.clone(), ..mined(state, mined_before.last(), time) };
    (b, mined_before.into_iter().chain([own]).collect())
}

#[test]
fn a_mined_block_carries_payments_again_and_relays_go_on_from_it() {
    let (mut state, coins) = switched();
    relayed(turn(&state, 1), &mut state, vec![], &[]);
    let last = state.history.back().unwrap().0;
    let tickets = several(&state, 2, last + 100, 100);
    let tx = pay(&state, &[(coins, 0)], vec![pays(90, 0)], 10);
    let (id, pool, pot) = (tx.id(), state.relay_pool(), state.relays.votes.pot);
    let (b, all) = back(&mut state, tickets, last + turns::ALONE, vec![tx]);
    let steps = state.course().unwrap().step(b.header.time) - state.height();
    assert_ne!(b.header.height, state.height() + steps, "its height is the mined chain's, its step the clock's");
    let mut reward = back(&mut state.clone(), several(&state, 2, last + 100, 100), last + turns::ALONE, vec![]).0;
    let height = reward.header.height;
    reward.coinbase = coinbase::pay(height, &[(MINER_ADDRESS.clone(), money::reward(height) + 10)], [1; 32]);
    reward.header.txs = reward.txs_root();
    let theirs: Vec<Block> = several(&state, 2, last + 100, 100).into_iter().chain([reward]).collect();
    assert_eq!(refused(&state, &theirs[2], &theirs), Reject::Coinbase, "the fees are not the miner's");
    assert_eq!(refused(&state, &b, &all[..2]), Reject::Mined, "its own reward comes in with it");
    taken(&mut state, &b, &all);
    assert_eq!(state.unspent(&id, 0).map(|(value, _)| value), Some(90));
    assert_eq!(state.course().unwrap().mined(), (b.header.height, b.header.id()));
    let shares: u64 = (0..steps).map(|step| money::relay_share(state.height() - step)).sum();
    assert_eq!((state.relay_pool() - pool - shares, state.relays.votes.pot - pot), (5, 5));
    // The next mined one stands on it, and a relay's block on that, dated before it.
    let (second, all) = back(&mut state, vec![], last + turns::ALONE + chain::FUTURE_LIMIT, vec![]);
    taken(&mut state, &second, &all);
    let turn = (last + turns::ALONE).next_multiple_of(TURN);
    relayed(turn, &mut state, vec![], &[]);
    assert_eq!(state.course().unwrap().turn(), turn);
}

#[test]
fn the_time_code_is_told_never_falls() {
    let (mut state, _) = switched();
    // `taken` checks it at every block. A mined one ten minutes ahead of every clock, then a relay's.
    let last = state.history.back().unwrap().0;
    let (ahead, all) = back(&mut state, vec![], last + turns::ALONE + chain::FUTURE_LIMIT, vec![]);
    taken(&mut state, &ahead, &all);
    for at in 0..12 {
        relayed((last + turns::ALONE).next_multiple_of(TURN) + at * TURN, &mut state, vec![], &[]);
    }
    // Eleven relays' blocks one a turn, then one that brings in six older tickets: a ticket runs no code.
    let told = state.time();
    let time = turn(&state, 1);
    let older = several(&state, 6, time - 1_500, 1);
    relayed(time, &mut state, vec![], &older);
    assert!(state.time() > told, "by the relays' own times alone");
    assert_eq!(state.time(), time - 5 * TURN);
    // A way back between relays' blocks: mined ones ahead, relays' again behind them.
    for ahead in [chain::FUTURE_LIMIT, 0, chain::FUTURE_LIMIT] {
        let time = state.history.back().unwrap().0.max(time) + turns::ALONE + ahead;
        let (b, all) = back(&mut state, vec![], time, vec![]);
        taken(&mut state, &b, &all);
    }
    let from = state.history.back().unwrap().0 - chain::FUTURE_LIMIT;
    for at in 1..12 {
        relayed(from.next_multiple_of(TURN) + at * TURN, &mut state, vec![], &[]);
    }
}

/// The same with nothing checked beside, for blocks a test takes many of or many steps after the last.
fn quick(time: u64, state: &mut State) {
    let link = link(state, time);
    let b = made(state, time, vec![], link, &[]);
    try_on(state, &b, &[]).unwrap();
}

/// Takes relays' blocks, each at the time its place is due and with its link, until `place` is the first not settled.
fn settle_to(state: &mut State, place: u64) {
    while state.course().unwrap().draw().place() < place {
        let due = state.course().unwrap().anchor().due(state.course().unwrap().draw().place());
        quick(due.next_multiple_of(TURN).max(turn(state, 1)), state);
    }
}

/// With the test network's numbers alone, as the next: a term of the others takes too many blocks.
#[test]
fn one_word_brings_a_link_for_every_place_through_three_terms_of_its_bond() {
    if EPOCH > 20 {
        return;
    }
    let (mut state, _) = switched();
    for place in 0..3 * money::TERM / money::WEEK * EPOCH {
        let value = *state.course().unwrap().draw().value();
        settle_to(&mut state, place + 1);
        assert_ne!(*state.course().unwrap().draw().value(), value, "place {place} by its link");
    }
    assert_eq!(state.bonds().registered().len(), 2);
}

/// The last link inside the bound and the first outside it, also once the blocks of both places are taken back.
#[test]
fn a_block_shows_a_link_as_far_below_the_last_one_as_the_bound_and_none_further() {
    if EPOCH > 20 {
        return;
    }
    let bare = |state: &mut State| {
        let course = state.course().unwrap();
        let time = course.anchor().due(course.draw().place()).next_multiple_of(TURN).max(turn(state, 1));
        (made(state, time, vec![], None, &[]), time)
    };
    let (mut state, _) = switched();
    while state.course().unwrap().draw().place() < SILENT - 1 {
        let (b, _) = bare(&mut state);
        try_on(&mut state, &b, &[]).unwrap();
    }
    let ((none, time), mut shown) = (bare(&mut state), state.clone());
    let last = link(&state, time);
    assert!(last.is_some(), "no relay has shown one, and it is the last that counts");
    let inside = made(&mut shown, time, vec![], last, &[]);
    taken(&mut shown, &inside, &[]);

    let first = try_on(&mut state, &none, &[]).unwrap();
    let (none, time) = bare(&mut state);
    let (place, by) = state.course().unwrap().open(time).unwrap();
    assert_eq!((place, link(&state, time)), (SILENT, None));
    let outside = links(usize::from(by == Some(name(1))))[usize::try_from(SILENT + 1).unwrap()];
    let b = made(&mut state.clone(), time, vec![], Some(outside), &[]);
    assert_eq!(refused(&state, &b, &[]), Reject::Link);
    let second = try_on(&mut state, &none, &[]).unwrap();
    for undo in [second, first] {
        state.undo(Undo::decode(&undo.encode()).unwrap());
    }
    taken(&mut state, &inside, &[]);
    assert!(state == shown);
}

#[test]
fn a_place_is_settled_by_its_own_relay_s_link_or_by_none() {
    let (state, _) = switched();
    let time = state.course().unwrap().anchor().due(0).next_multiple_of(TURN);
    let (place, by) = state.course().unwrap().open(time).unwrap();
    let holder = usize::from(by == Some(name(1)));
    let with = |link: Link| made(&mut state.clone(), time, vec![], Some(link), &[]);
    let right = links(holder)[1];
    assert_eq!((place, link(&state, time)), (0, Some(right)));
    assert_eq!(refused(&state, &with(links(1 - holder)[1]), &[]), Reject::Link, "a right link of another relay");
    assert_eq!(refused(&state, &with(links(holder)[2]), &[]), Reject::Link, "of another place");
    assert_eq!(refused(&state, &with([5; 64]), &[]), Reject::Link);
    let (mut shown, mut none) = (state.clone(), state.clone());
    let b = with(right);
    taken(&mut shown, &b, &[]);
    let b = made(&mut none, time, vec![], None, &[]);
    taken(&mut none, &b, &[]);
    let value = |state: &State| *state.course().unwrap().draw().value();
    assert_ne!(value(&shown), value(&state));
    assert_eq!(value(&none), value(&state), "an empty place leaves it");
    let places = |state: &State| state.relays.votes.places.get(&name(holder)).copied();
    assert_eq!((places(&shown), places(&none)), (Some((1, 1)), Some((1, 0))));
}

#[test]
fn code_reads_a_step_s_chance_once_the_draw_has_it_and_the_same_for_good() {
    let (mut state, _) = switched();
    let anchor = *state.course().unwrap().anchor();
    let below = anchor.height - contract::BURIED;
    let id = state.seen[usize::try_from(below).unwrap()];
    assert_eq!(state.shown(below), Some(contract::chance(&id)), "a mined block's as before");
    let step = anchor.height + 2;
    settle_to(&mut state, anchor.reads(step));
    assert_eq!(state.shown(step), None);
    settle_to(&mut state, anchor.reads(step) + 1);
    let value = *state.course().unwrap().draw().value();
    let far = turn(&state, 1) + 10 * chain::TARGET;
    relayed(far, &mut state, vec![], &[]);
    assert_eq!(state.shown(step), Some(value));
    assert_eq!(state.shown(anchor.height), Some(contract::chance(&state.course().unwrap().mined().1)));
    settle_to(&mut state, anchor.reads(step) + 9);
    assert_eq!(state.shown(step), Some(value));
    assert_eq!(state.shown(state.height() - 1), None, "too near");
}

/// A contract that draws by a step fails for as long as places are settled by none, however many, and no longer than
/// until the first that is settled by its link.
#[test]
fn a_call_that_draws_fails_until_a_place_is_settled_by_its_link() {
    let (mut state, _) = switched();
    let paid = unshield(&state, 31, vec![pays(super::full::COINS, 0), pays(super::full::COINS, 0)], 5);
    let coins = paid.id();
    relayed(turn(&state, 1), &mut state, vec![paid], &[]);
    let (anchor, program) = (*state.course().unwrap().anchor(), super::full::draws());
    let (step, at) = (anchor.height + 2, keys::t_full(&tx::full::program(&program), &coins, 0));
    let kept = |state: &State| state.contract(&at).map(|contract| contract.kept[&b"id"[..]].clone());
    let new = super::full::drawing(tx::To::New(program), at, step, true);
    let new = super::full::call(&state, (coins, 0), new);
    relayed(turn(&state, 1), &mut state, vec![new], &[]);
    assert_eq!(kept(&state), Some(vec![0; 64]), "it is there, and found no chance yet");

    let due = |state: &State| {
        let course = state.course().unwrap();
        course.anchor().due(course.draw().place()).next_multiple_of(TURN).max(turn(state, 1))
    };
    while state.course().unwrap().draw().place() < anchor.reads(step) + 10 {
        let time = due(&state);
        let b = made(&mut state, time, vec![], None, &[]);
        try_on(&mut state, &b, &[]).unwrap();
    }
    // One place more, by its link or by none, and the call in the block after.
    let asks = |shown: bool| {
        let mut state = state.clone();
        let time = due(&state);
        let link = link(&state, time).filter(|_| shown);
        let b = made(&mut state, time, vec![], link, &[]);
        taken(&mut state, &b, &[]);
        let call = super::full::drawing(tx::To::At(at), at, step, false);
        let call = super::full::call(&state, (coins, 1), call);
        let time = turn(&state, 1);
        let b = made(&mut state, time, vec![call], None, &[]);
        taken(&mut state, &b, &[]);
        (kept(&state).unwrap(), state.course().unwrap().draw().value().to_vec())
    };
    assert_eq!(asks(false).0, [0; 64], "it said no and kept nothing");
    let (found, value) = asks(true);
    assert_eq!(found, value);
}

/// Two votes of `relay` that are against each other, after the block that is `number`th.
fn twice(relay: usize, number: u64) -> Wrong {
    both(relay, (number, [7; 64]), [[1; 64], [2; 64]])
}

/// The relay's votes for both `blocks` in one round of the decision after the block `after`.
fn both(relay: usize, after: (u64, Digest), blocks: [Digest; 2]) -> Wrong {
    let identity = keys::Identity::new(RELAYS[relay]);
    let said = blocks.map(|block| {
        let message = Message { round: 0, said: First(Some(block), None) };
        (message, Box::new(identity.vote(&voted(&after, message), [5; 32])))
    });
    Wrong { key: Box::new(*identity.key()), proof: Proof::Votes(Votes { after, said }) }
}

/// The relays' block of this `time` that carries `wrongs`.
fn proves(state: &mut State, time: u64, wrongs: Vec<Wrong>) -> Block {
    let link = link(state, time);
    let mut b = made(state, time, vec![], link, &[]);
    b.wrongs = wrongs;
    b.header.txs = b.txs_root();
    b
}

/// The entry of that relay's bond.
fn bonded(state: &State, relay: usize) -> tx::Entry {
    state.bonds().registered().iter().find(|(_, held)| held.name == name(relay)).unwrap().0
}

fn revoke(state: &State, relay: usize, coins: Digest) -> Tx {
    changes(state, coins, tx::Bond::Revoke(bonded(state, relay)))
}

/// That relay's bond renamed to its own name by a later word, which carries `end` if given. It spends `coins`.
fn renames(state: &State, relay: usize, coins: Digest, end: Option<Link>) -> Tx {
    let registered = state.bonds().registered();
    let (entry, held) = registered.iter().find(|(_, held)| held.name == name(relay)).unwrap();
    let (identity, owner) = (keys::Identity::new(RELAYS[relay]), keys::t_address(t_keys(0)));
    let mut tx = pay(state, &[(coins, 0)], vec![pays(state.unspent(&coins, 0).unwrap().0 - 1, 0)], 1);
    tx.bond = Some(tx::Bond::Rename(*entry, tx::Claim::linked(&identity, &owner, held.top.1 + 1, end, [1; 32])));
    sign(&mut tx, t_keys(0));
    tx
}

/// Who holds the place open now would else try chains until one of them gives the value it likes.
#[test]
fn a_new_chain_of_links_shows_none_for_a_place_already_drawn() {
    let (mut state, coins) = switched();
    settle_to(&mut state, 3);
    let place = state.course().unwrap().draw().place();
    let time = state.course().unwrap().anchor().due(place).next_multiple_of(TURN);
    let relay = usize::from(state.course().unwrap().open(time).unwrap().1 == Some(name(1)));
    let (old, new) = (link(&state, time).unwrap(), chained(relay, 7));
    let tx = renames(&state, relay, coins, Some(new[0]));
    relayed(time - TURN, &mut state, vec![tx], &[]);
    let with = |link: Link| made(&mut state.clone(), time, vec![], Some(link), &[]);
    for link in &new[1..10] {
        assert_eq!(refused(&state, &with(*link), &[]), Reject::Link, "a link chosen once the value was known");
    }
    let (b, mut state) = (with(old), state.clone());
    taken(&mut state, &b, &[]);
}

#[test]
fn a_new_chain_in_the_block_that_settles_an_epoch_s_last_place_waits_for_the_draw_after() {
    if EPOCH > 400 {
        return;
    }
    let (mut state, coins) = switched();
    settle_to(&mut state, EPOCH - 1);
    let time = state.course().unwrap().anchor().due(EPOCH - 1).next_multiple_of(TURN);
    let tx = renames(&state, 0, coins, Some([7; 64]));
    relayed(time, &mut state, vec![tx], &[]);
    let down = |place| state.course().unwrap().down(&name(0), place);
    assert_eq!(state.course().unwrap().draw().place(), EPOCH);
    // Who made it knew the value that the epoch after next is dealt by.
    assert_eq!([down(3 * EPOCH - 1), down(3 * EPOCH)], [Some(3 * EPOCH), Some(1)]);
}

#[test]
fn a_relay_that_has_a_chain_of_links_takes_no_word_without_one() {
    let (state, coins) = switched();
    assert_eq!(state.admits(&renames(&state, 0, coins, None), |_| true), Err(Reject::Relay));
    assert!(state.admits(&renames(&state, 0, coins, Some([7; 64])), |_| true).is_ok());
}

#[test]
fn a_relay_that_signs_twice_in_its_last_hour_is_cut_with_all_it_had() {
    let (mut state, coins) = switched();
    settle_to(&mut state, 3);
    let revoked = revoke(&state, 0, coins);
    relayed(turn(&state, 1), &mut state, vec![revoked], &[]);
    let lists = |state: &State| state.course().unwrap().voters().iter().any(|(of, _)| *of == name(0));
    assert!(lists(&state) && state.bonds().registered().len() == 1, "off the registry, and it still votes");
    // The last block it votes after: the one before the first list without it.
    while lists(&state) {
        let place = state.course().unwrap().draw().place();
        settle_to(&mut state, place + 1);
    }
    let (last, held, time) = (state.blocks.size() - 2, state.bonds().total(), turn(&state, 1));
    let b = proves(&mut state, time, vec![twice(0, last)]);
    taken(&mut state, &b, &[]);
    assert_eq!(state.bonds().total(), held - money::BOND, "all it had");
}

#[test]
fn a_vote_for_a_mined_block_and_one_for_a_relay_s_in_one_round_are_two_votes() {
    let (mut state, _) = switched();
    relayed(turn(&state, 1), &mut state, vec![], &[]);
    let (after, last) = ((state.blocks.size() - 1, state.tip()), state.history.back().unwrap().0);
    let (own, _) = back(&mut state.clone(), vec![], last + turns::ALONE, vec![]);
    let theirs = made(&mut state.clone(), turn(&state, 1), vec![], None, &[]);
    assert!(own.header.last == theirs.header.prev && own.header.difficulty > 0 && theirs.header.difficulty == 0);
    let ids = [own.header.id(), theirs.header.id()];
    relayed(turn(&state, 1), &mut state, vec![], &[]);
    let (total, time) = (state.bonds().total(), turn(&state, 1));
    let b = proves(&mut state, time, vec![both(0, after, ids)]);
    taken(&mut state, &b, &[]);
    assert_eq!(state.bonds().total(), total - money::BOND);
}

#[test]
fn a_bond_answers_to_the_last_step_of_the_window_in_a_later_block_of_it_too_and_no_longer() {
    let (mut state, coins) = switched();
    settle_to(&mut state, 3);
    let revoked = revoke(&state, 0, coins);
    relayed(turn(&state, 1), &mut state, vec![revoked], &[]);
    while state.course().unwrap().lists(&name(0)) {
        let place = state.course().unwrap().draw().place();
        settle_to(&mut state, place + 1);
    }
    // `after` is in the last step a list had it in: the window counts from there.
    let (after, step) = (state.blocks.size() - 2, state.voted(state.blocks.size() - 2).unwrap());
    let anchor = *state.course().unwrap().anchor();
    let begins = |step: u64| (anchor.time + (step - anchor.height) * chain::TARGET).next_multiple_of(TURN);
    let end = step + money::HOLD;
    quick(begins(end), &mut state);
    let (mut late, time) = (state.clone(), turn(&state, 1));
    let b = proves(&mut state, time, vec![twice(0, after)]);
    assert_eq!(b.header.height, end, "a later block of the window's last step");
    let total = state.bonds().total();
    taken(&mut state, &b, &[]);
    assert_eq!(state.bonds().total(), total - money::BOND);
    let b = proves(&mut late, begins(end + 1), vec![twice(0, after)]);
    assert_eq!(refused(&late, &b, &[]), Reject::Wrong, "one step after");
}

#[test]
fn a_name_given_up_is_no_other_bond_s_while_a_list_or_a_draw_has_it() {
    let (mut state, coins) = switched();
    let revoked = revoke(&state, 0, coins);
    let paid = revoked.id();
    relayed(turn(&state, 1), &mut state, vec![revoked], &[]);
    let again = |state: &State| state.admits(&bonds(unshield(state, 31, vec![], 1), 0, state.bond()), |_| true);
    assert_eq!(again(&state), Err(Reject::Relay));
    let entry = state.relays.bonds.iter().find(|(_, held)| held.revoked).map(|(at, _)| *at).unwrap();
    let mut rename = pay(&state, &[(paid, 0)], vec![pays(state.unspent(&paid, 0).unwrap().0 - 1, 0)], 1);
    rename.bond = Some(tx::Bond::Rename(entry, claim_at(RELAYS[0], state.time())));
    sign(&mut rename, t_keys(0));
    assert_eq!(state.admits(&rename, |_| true), Err(Reject::Relay), "nor its own again");
    settle_to(&mut state, STOOD + 2);
    assert!(!state.course().unwrap().lists(&name(0)));
    let again = |state: &State| {
        let mut free = bonds(unshield(state, 31, vec![], 1), 0, state.bond());
        if let Some(tx::Bond::Post { claim, .. }) = &mut free.bond {
            *claim = claim_at(RELAYS[0], state.time());
        }
        free.own(t_keys(0), [2; 32]);
        state.admits(&free, |_| true)
    };
    assert_eq!(again(&state), Err(Reject::Relay), "it holds places of the epochs that are drawn");
    // The last draw that counts it is that of the last epoch that began by then.
    let last = (STOOD / EPOCH + 2) * EPOCH;
    if EPOCH <= 400 {
        settle_to(&mut state, last - 1);
        assert_eq!(again(&state), Err(Reject::Relay));
        settle_to(&mut state, last);
        assert_eq!(again(&state), Ok(0));
    }
}

/// A third relay's seed, which has no bond of its own.
const THIRD: [u8; 32] = [23; 32];

/// The word of the relay of seed `relay` that address 0 may hold its bond, good until `until`.
fn word(relay: [u8; 32], until: u64) -> tx::Claim {
    tx::Claim::new(&keys::Identity::new(relay), &keys::t_address(t_keys(0)), until, [1; 32])
}

/// The bond at `entry` changed as `change` says. It spends `coins` and gives them back.
fn changes(state: &State, coins: Digest, change: tx::Bond) -> Tx {
    let mut tx = pay(state, &[(coins, 0)], vec![pays(state.unspent(&coins, 0).unwrap().0 - 1, 0)], 1);
    tx.bond = Some(change);
    sign(&mut tx, t_keys(0));
    tx
}

/// A bond posted for the relay `claim` is of, by a transaction whose nullifiers are `nf` and the next.
fn posting(state: &State, nf: u8, claim: tx::Claim) -> Tx {
    let mut tx = posts(unshield(state, nf, vec![], 1), RELAYS[0], state.bond());
    if let Some(tx::Bond::Post { claim: own, .. }) = &mut tx.bond {
        *own = claim;
    }
    tx.own(t_keys(0), [2; 32]);
    tx
}

/// Whether the bond at `entry` may change to the relay of `claim`, and whether another may be posted for it.
fn may(state: &State, (entry, coins): (tx::Entry, Digest), claim: &tx::Claim) -> [bool; 2] {
    let renamed = changes(state, coins, tx::Bond::Rename(entry, claim.clone()));
    [renamed, posting(state, 91, claim.clone())].map(|tx| state.admits(&tx, |_| true).is_ok())
}

/// While the blocks are mined, and so with no draw that a name has to wait for.
#[test]
fn a_name_s_words_only_rise_whichever_bond_they_are_for() {
    let (mut state, mut coins) = funded();
    let until = state.time() + tx::Claim::LASTS / 2;
    let own = |later: u64| word(RELAYS[0], until + later);
    let mut step = |state: &mut State, change: tx::Bond| {
        let tx = changes(state, coins, change);
        coins = tx.id();
        super::taken(state, vec![tx]);
        coins
    };
    let post = posting(&state, 11, own(1));
    let entry = post.id();
    super::taken(&mut state, vec![post]);
    // Its bond takes another name, and its own is free.
    let coins = step(&mut state, tx::Bond::Rename(entry, word(THIRD, until)));
    for (later, good) in [(0, false), (1, false), (2, true)] {
        assert_eq!(may(&state, (entry, coins), &own(later)), [good; 2], "a word {later} later");
    }
    let mut bare = state.clone();
    bare.relays.words = Words::default();
    assert_ne!(bare.root(), state.root(), "a header's state is of the last words too");
    // Another bond takes it, and is given up.
    let post = posting(&state, 13, own(2));
    let other = post.id();
    super::taken(&mut state, vec![post]);
    let coins = step(&mut state, tx::Bond::Revoke(other));
    assert_eq!([2, 3].map(|later| may(&state, (entry, coins), &own(later))), [[false; 2], [true; 2]]);
    step(&mut state, tx::Bond::Rename(entry, own(3)));
}

/// And so the state stays the bytes it was, as `still` has it of a whole chain.
#[test]
fn below_the_height_that_words_carry_links_from_none_is_kept() {
    let mut state = State::default();
    grow(&mut state, LINKS_FROM - 1);
    let (identity, owner) = (keys::Identity::new(RELAYS[0]), keys::t_address(t_keys(0)));
    let linked = tx::Claim::linked(&identity, &owner, state.time() + 1, Some([7; 64]), [1; 32]);
    assert_eq!(state.admits(&posting(&state, 11, linked), |_| true), Err(Reject::Relay));
    for (nf, relay, kept) in [(11, RELAYS[0], false), (13, RELAYS[1], true)] {
        let post = posting(&state, nf, word(relay, state.time() + 1));
        super::taken(&mut state, vec![post]);
        assert_eq!(!state.relays.words.is_empty(), kept);
    }
}

#[test]
fn a_last_word_is_kept_while_one_of_its_time_is_good_and_no_longer() {
    // The time words are judged by comes to that of this one, or steps one past it.
    for past in [0, 1] {
        let (mut state, coins) = funded();
        grow(&mut state, chain::MEDIAN_OF as u64); // From here on each block takes the median on by one `TARGET`.
        let until = state.time() + 3 * chain::TARGET - past;
        let (post, own) = (posting(&state, 11, word(RELAYS[0], until)), word(RELAYS[0], until));
        let entry = post.id();
        super::taken(&mut state, vec![post]);
        let gone = changes(&state, coins, tx::Bond::Rename(entry, word(THIRD, until + chain::TARGET + past)));
        let at = (entry, gone.id());
        super::taken(&mut state, vec![gone]);
        super::taken(&mut state, vec![]);
        assert_eq!((state.time(), own.fresh(state.time())), (until + past, past == 0));
        assert!(!state.relays.words.admits(&own));
        assert_eq!([0, 1].map(|later| may(&state, at, &word(RELAYS[0], until + later))), [[false; 2], [true; 2]]);
        super::taken(&mut state, vec![]);
        assert_eq!(state.relays.words.admits(&own), past == 1, "gone in the first block judged past its time");
        super::taken(&mut state, vec![]);
        assert!(state.relays.words.admits(&own) && !state.relays.words.is_empty(), "the other's is a block later");
        super::taken(&mut state, vec![]);
        assert!(state.relays.words.is_empty(), "both are gone");
    }
}

#[test]
fn a_last_word_goes_once_the_time_code_is_told_is_past_it() {
    let (mut state, coins) = switched();
    let (entry, third) = (bonded(&state, 0), word(THIRD, state.time()));
    let gone = changes(&state, coins, tx::Bond::Rename(entry, third.clone()));
    relayed(turn(&state, 1), &mut state, vec![gone], &[]);
    let mut kept = true;
    while kept {
        assert!(!state.relays.words.admits(&third));
        kept = third.fresh(state.time());
        relayed(turn(&state, 1), &mut state, vec![], &[]);
    }
    assert!(state.relays.words.admits(&third));
}

#[test]
fn a_name_no_draw_has_any_more_still_takes_no_word_but_a_later_one() {
    // Under the main network's numbers a word is good no longer than a draw has its name.
    if EPOCH > 400 {
        return;
    }
    let (mut state, coins) = switched();
    let (entry, until) = (bonded(&state, 0), state.bonds().registered()[0].1.top.1);
    let gone = changes(&state, coins, tx::Bond::Rename(entry, word(THIRD, until)));
    let at = (entry, gone.id());
    relayed(turn(&state, 1), &mut state, vec![gone], &[]);
    let own = |later: u64| word(RELAYS[0], until + later);
    assert_eq!(may(&state, at, &own(1)), [false; 2], "a draw has it");
    while !state.undealt(&tx::Bond::Rename(entry, own(1))) || state.course().unwrap().lists(&name(0)) {
        let place = state.course().unwrap().draw().place();
        settle_to(&mut state, place + 1);
    }
    assert!(own(0).fresh(state.time()));
    assert_eq!([0, 1].map(|later| may(&state, at, &own(later))), [[false; 2], [true; 2]]);
    let back = changes(&state, at.1, tx::Bond::Rename(entry, own(1)));
    relayed(turn(&state, 1), &mut state, vec![back], &[]);
}

#[test]
fn what_moves_a_relay_s_coins_moves_no_draw_already_laid_and_no_order_known() {
    let (mut state, coins) = switched();
    settle_to(&mut state, 5);
    let laid = |state: &State| {
        let course = state.course().unwrap();
        (course.voters().to_vec(), course.proposers(state.blocks.size() + 3))
    };
    let time = turn(&state, 1);
    // One bond revoked, one cut, one posted: each beside a chain in which nothing happened.
    let mut plain = state.clone();
    let b = made(&mut plain, time, vec![], None, &[]);
    try_on(&mut plain, &b, &[]).unwrap();
    let mut revoked = state.clone();
    let b = made(&mut revoked, time, vec![revoke(&state, 0, coins)], None, &[]);
    try_on(&mut revoked, &b, &[]).unwrap();
    let mut cut = state.clone();
    let b = proves(&mut cut, time, vec![twice(0, state.blocks.size() - 1)]);
    try_on(&mut cut, &b, &[]).unwrap();
    assert!(cut.bonds().total() < plain.bonds().total());
    for (other, what) in [(&mut revoked, "revoked"), (&mut cut, "cut")] {
        let mut plain = plain.clone();
        assert_eq!(laid(other), laid(&plain), "{what}");
        for place in 6..5 + STOOD {
            settle_to(other, place);
            settle_to(&mut plain, place);
            assert_eq!(laid(other), laid(&plain), "{what}, at place {place}");
            let open = |state: &State| state.course().unwrap().open(u64::MAX);
            assert_eq!(open(other), open(&plain));
        }
        settle_to(other, 5 + STOOD + 2);
        assert_eq!(other.course().unwrap().voters().len(), 1, "{what}: from then on it counts");
    }
}

#[test]
fn a_block_holds_what_its_turns_give_it_room_for_and_a_step_s_for_one_alone_in_the_turn_the_clock_gives_it() {
    let (mut state, _) = switched();
    relayed(turn(&state, 1), &mut state, vec![], &[]);
    // The turn after the next is the first of a step by the clock.
    while !turns::wide(turn(&state, 2)) {
        relayed(turn(&state, 1), &mut state, vec![], &[]);
    }
    let paying = |state: &State, n: u8, proof: usize| {
        let mut tx = spend(state, [[n; 64], [n + 100; 64]], tx::fee_floor(2, 0));
        tx.proof = vec![1; 64 + proof];
        tx
    };
    let (all, last) = (usize::try_from(chain::TARGET / TURN).unwrap(), state.history.back().unwrap().0);
    let fits = |turns: u64, proofs: &[usize]| {
        let txs = (50..).zip(proofs).map(|(n, proof)| paying(&state, n, *proof)).collect();
        let b = made(&mut state.clone(), last + turns * TURN, txs, None, &[]);
        match try_on(&mut state.clone(), &b, &[]) {
            Ok(_) => true,
            Err(reject) => {
                assert_eq!(reject, Reject::Size);
                false
            }
        }
    };
    let part = tx::PROOFS / all;
    assert!(fits(1, &[part / 2, part / 2]) && !fits(1, &[part / 2, part / 2 + all]), "a turn's");
    assert!(fits(3, &[part, part, part]) && !fits(3, &[part, part, part, all]), "three turns'");
    // The largest measured: 16 notes in and as many out.
    assert!(fits(1, &[594_000]), "a payment alone always");
    assert!(!fits(1, &[tx::PROOFS]) && !fits(1, &[part + all]), "one alone has no more than its turns'");
    assert!(fits(2, &[tx::PROOFS]) && !fits(2, &[tx::PROOFS - part, 1]), "but in the first of a step, and alone");
    assert!(!fits(3, &[tx::PROOFS]), "and not in the one after");
    assert!(fits(all as u64, &[tx::PROOFS]), "a step's, once that is over");
    assert!(!fits(10 * chain::TARGET / TURN, &[tx::PROOFS, 1]), "a step's at most");
}

#[test]
fn a_block_holds_no_more_transactions_than_a_node_reads_the_ids_of_however_small_they_are() {
    let (mut state, _) = switched();
    let time = turn(&state, chain::TARGET / TURN);
    let link = link(&state, time);
    let mut b = made(&mut state, time, vec![], link, &[]);
    let tiny = |_| Tx {
        version: tx::VERSION,
        anchor: [0; 64],
        not_before: 0,
        reveal: [0; 32],
        pool: money::pool_at(state.height()),
        moves: vec![],
        nullifiers: vec![],
        outputs: vec![],
        t_inputs: vec![],
        t_outputs: vec![],
        fee: 0,
        proof: vec![],
        bond: None,
        carried: vec![],
        calls: vec![],
        full: None,
        seals: vec![],
    };
    let mut why = |count| {
        b.txs = (0..count).map(tiny).collect();
        b.header.txs = b.txs_root();
        try_on(&mut state.clone(), &b, &[]).err()
    };
    assert_eq!((why(HELD), why(HELD + 1)), (None, Some(Reject::Size)));
}

#[test]
fn a_payment_may_name_the_root_of_any_block_of_the_last_steps() {
    let (mut state, _) = switched();
    let first = state.tree().root();
    // As many blocks as roots are kept, each with notes of a payment made before the first, in a few steps: what is
    // kept goes by steps.
    let paid = spend(&state, [[1; 64], [2; 64]], 0).encode();
    for n in 0..=u8::try_from(ANCHORS).unwrap() {
        let mut tx = Tx::decode(&paid).unwrap();
        tx.nullifiers = [3, 4].map(|of| [of, n].repeat(32).try_into().unwrap()).to_vec();
        let time = turn(&state, 1);
        let b = made(&mut state, time, vec![tx], None, &[]);
        try_on(&mut state, &b, &[]).unwrap();
    }
    let mut old = spend(&state, [[201; 64], [202; 64]], 0);
    old.anchor = first;
    assert_eq!(state.admits(&old, |_| true), Ok(0), "of before all of them");
    let later = turn(&state, 1) + (ANCHORS as u64 + 1) * chain::TARGET;
    quick(later, &mut state);
    assert_eq!(state.admits(&old, |_| true), Err(Reject::Anchor));
}

#[test]
fn half_the_fees_are_paid_for_voting_by_the_places_a_relay_showed_its_link_for() {
    let (mut state, coins) = switched();
    let tx = pay(&state, &[(coins, 0)], vec![pays(60, 0)], 40);
    relayed(turn(&state, 1), &mut state, vec![tx], &[]);
    assert_eq!(state.relays.votes.pot, 20);
    // The period in which both held their bonds from its first step on: one shows every link, one half of them.
    let left = |state: &State| state.height().next_multiple_of(money::WEEK) - state.height();
    let to = turn(&state, 1) + (left(&state) + 1) * chain::TARGET;
    relayed(to, &mut state, vec![], &[]);
    assert_eq!(state.relays.votes.pot, 20, "neither held a bond all period");
    state.relays.votes.pot = 1_000_000;
    state.relays.votes.places = BTreeMap::from([(name(0), (10, 10)), (name(1), (10, 5))]);
    let before = state.bonds().total();
    let to = turn(&state, 1) + (left(&state) + 1) * chain::TARGET;
    quick(to, &mut state);
    let paid = |relay: usize| state.bonds().owed(&name(relay), state.height());
    assert_eq!((paid(0), paid(1)), (500_000, 250_000));
    assert_eq!(state.bonds().total() - before, 750_000);
    assert_eq!(state.relays.votes.pot, 250_000, "what is not earned waits");
    assert_eq!(state.relays.votes.places.len(), 1, "counted anew, the block's own place the first");
}

#[test]
fn a_whole_epoch_of_links_is_drawn_from_what_stood_an_epoch_before() {
    if EPOCH > 400 {
        return;
    }
    let (mut state, _) = switched();
    settle_to(&mut state, 2 * EPOCH + 1);
    let shown = state.relays.votes.places.values().fold((0, 0), |sum, had| (sum.0 + had.0, sum.1 + had.1));
    assert_eq!(shown.0, shown.1, "every place had its link");
}
