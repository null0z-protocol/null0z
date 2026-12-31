//! Blocks once relays make them: steps, turns, the rewards that come in, the draw, the time code is told, names and
//! their window, room and fees. The switch is wherever a test makes it.

use super::*;
use crate::anchors::Roots;
use coinbase::wrong::{Votes, voted};
use finality::{Message, Said::First};
use turns::{EPOCH, LINKS, Link, SILENT, STOOD, TURN};
use tx::full;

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

/// Those of the chain whose lowest link that the tests have a place for is made of `seed`: as many as the places of the
/// longest test of each network's numbers.
fn chained(relay: usize, seed: u8) -> Vec<Link> {
    let (name, mut links) = (name(relay), vec![[seed; 64]]);
    for _ in 0..LINKS.min((80 * EPOCH).clamp(2_000, 50_400)) {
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
        round: 0,
    };
    b.header.txs = b.txs_root();
    b
}

/// The state takes any number: it cannot know the round.
#[test]
fn a_relay_s_block_names_its_round_and_the_bytes_of_a_mined_one_have_none() {
    let (mut state, _) = switched();
    let time = turn(&state, 1);
    let mut b = made(&mut state, time, vec![], None, &[]);
    let first = b.header.id();
    for (round, link) in [(0, None), (7, None), (u32::MAX, Some([1; 64]))] {
        b.link = link;
        b.names(round);
        let (bytes, light) = (b.encode(), Block::decode(&b.light()).unwrap());
        let back = Block::decode(&bytes).unwrap();
        assert_eq!((back.round, back.link, light.round), (round, link, round));
        assert!(back.encode() == bytes && back.rooted() && back.rooted_by(&[]) && light.rooted());
        assert_eq!(back.header.id() == first, round == 0);
    }
    b.round = 1;
    assert!(!b.rooted(), "none of another round has its ID");

    let mined = mined(&state, None, time);
    assert_eq!(Block::decode(&mined.encode()).unwrap().round, 0);
    b = made(&mut state, time, vec![], None, &[]);
    // Whether a block is read whose last bytes, but for `cut` of them, are followed by a part so long.
    let read = |b: &Block, cut: usize, long: u32| {
        let mut bytes = b.encode();
        bytes.truncate(bytes.len() - cut);
        bytes.extend(long.to_le_bytes());
        bytes.extend(vec![1; long as usize]);
        Block::decode(&bytes).is_some()
    };
    let long = [0, 3, 4, 5, 64, 67, 68, 69];
    assert_eq!(long.map(|long| read(&b, 8, long)), long.map(|long| [4, 68].contains(&long)));
    assert_eq!(long.map(|long| read(&mined, 0, long)), [false; 8]);

    b.names(9);
    taken(&mut state, &b, &[]);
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
    let mut b = Block {
        header,
        coinbase,
        reports: vec![],
        wrongs: vec![],
        txs,
        merge: vec![],
        results: vec![],
        link,
        round: 0,
    };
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
    try_on(&mut undone, b, mined).unwrap();
    assert!(undone == *state, "done again");
    let waits = state.maturing.iter().flat_map(|due| &due.coins).map(|(_, (value, _))| value).sum::<u64>();
    let due = waits + state.relays.returned.iter().map(|ret| ret.value).sum::<u64>() + state.relays.votes.pot;
    let vested = (0..=state.height()).flat_map(coinbase::vested).map(|(_, coin)| coin.value).sum::<u64>();
    let vesting = (0..=state.height()).map(money::treasury).sum::<u64>() - vested;
    let held = inside(state) + state.transparent() + state.relay_pool() + state.bonds().total() + due + vesting;
    assert_eq!(held, issued(state), "the supply at {}", state.height());
}

/// Takes a relay's block of this `time` with `txs`, its place's link if one is open, and what `mined` brings in.
fn relayed(time: u64, state: &mut State, txs: Vec<Tx>, mined: &[Block]) {
    let (link, given) = (link(state, time), txs.len());
    let b = made(state, time, txs, link, mined);
    assert_eq!(b.txs.len(), given, "whoever makes a block leaves out what the rules refuse");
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

/// Red if a panic over a relay's block leaves the steps before it passed, or one in the middle of a change goes unseen.
#[test]
fn a_panic_over_a_relay_s_block_takes_the_steps_before_it_back() {
    let (mut state, _) = switched();
    let time = turn(&state, 3 * chain::TARGET / TURN);
    let (tx, own) = (unshield(&state, 31, vec![], 1), link(&state, time));
    let b = made(&mut state, time, vec![tx], own, &[]);
    assert!(state.course().unwrap().step(time) > state.height() && b.txs.len() == 1);
    let before = state.clone();
    let judged = state.relayed(&b, &[], time, |_| panic!("a check that fails"), &Machine::here());
    assert_eq!(judged.err(), Some(Reject::Fault), "no word on the block");
    assert!(state == before && !state.half());
    FAILS.set(true);
    let applied = catch_unwind(AssertUnwindSafe(|| try_on(&mut state, &b, &[]).is_ok()));
    assert!(applied.is_err() && state.half());
    let mut state = before.clone();
    let undo = try_on(&mut state, &b, &[]).unwrap();
    assert!(!state.half());
    state.undo(undo);
    assert!(state == before && !state.half());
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
    // Three, so that its height is not by chance the step: with the main network's numbers that is the third.
    let tickets = several(&state, 3, last + 100, 100);
    let tx = pay(&state, &[(coins, 0)], vec![pays(90, 0)], 10);
    let (id, pool, pot) = (tx.id(), state.relay_pool(), state.relays.votes.pot);
    let (b, all) = back(&mut state, tickets, last + turns::ALONE, vec![tx]);
    let steps = state.course().unwrap().step(b.header.time) - state.height();
    assert_ne!(b.header.height, state.height() + steps, "its height is the mined chain's, its step the clock's");
    let mut reward = back(&mut state.clone(), several(&state, 3, last + 100, 100), last + turns::ALONE, vec![]).0;
    let height = reward.header.height;
    reward.coinbase = coinbase::pay(height, &[(MINER_ADDRESS.clone(), money::reward(height) + 10)], [1; 32]);
    reward.header.txs = reward.txs_root();
    let theirs: Vec<Block> = several(&state, 3, last + 100, 100).into_iter().chain([reward]).collect();
    assert_eq!(refused(&state, &theirs[3], &theirs), Reject::Coinbase, "the fees are not the miner's");
    assert_eq!(refused(&state, &b, &all[..3]), Reject::Mined, "its own reward comes in with it");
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

#[test]
#[cfg_attr(
    not(any(feature = "test-network", feature = "public-test-network")),
    ignore = "with the main network's numbers three terms have 786,240 places, each a block"
)]
fn one_word_brings_a_link_for_every_place_through_three_terms_of_its_bond() {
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
#[cfg_attr(
    not(feature = "test-network"),
    ignore = "but on the test network the bound is 1,128,960 places, each a block"
)]
fn a_block_shows_a_link_as_far_below_the_last_one_as_the_bound_and_none_further() {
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

/// A relay's block of this `time` that is to hold all of these, chosen before the steps up to it.
fn chosen(state: &mut State, time: u64, txs: Vec<Tx>, reports: Vec<Report>, wrongs: Vec<Wrong>) -> Block {
    let link = link(state, time);
    let mut b = made(state, time, txs, link, &[]);
    (b.reports, b.wrongs) = (reports, wrongs);
    state.completes(&mut b, &Machine::here()).unwrap();
    b
}

/// The time at which the `step` begins.
fn begins(state: &State, step: u64) -> u64 {
    let anchor = state.course().unwrap().anchor();
    (anchor.time + (step - anchor.height) * chain::TARGET).next_multiple_of(TURN)
}

#[test]
fn a_block_is_made_without_the_wrongs_that_run_out_in_the_steps_before_it() {
    use coinbase::wrong::{PLACE, ROUTE, signed};
    let (mut state, coins) = switched();
    let first = state.height();
    relayed(begins(&state, first + 1), &mut state, vec![], &[]);
    // Two that are no relays here have pay held in a bond, the second for two steps longer.
    let others = [41, 42].map(|seed| keys::Identity::new([seed; 32]));
    let entry = bonded(&state, 0);
    for (came, other) in [first, first + 2].into_iter().zip(&others) {
        let (pay, mut step) = ((entry, keys::node_name(other.key()), 5), state.relays.bonds.take(came, &[], &[]));
        state.relays.bonds.settle(came, &[pay], (money::BOND, &Checks::default()), &mut step);
    }
    state.gather();
    let time = begins(&state, first + money::HOLD + 1);
    let notices = |by: &keys::Identity| {
        let said = [1, 2].map(|route| {
            let (bond, place, route) = ([1; 64], [2; PLACE], Box::new([route; ROUTE]));
            let signature = Box::new(by.notice(&signed(&bond, &place, &route, time), [5; 32]));
            Said { bond, place, route, time, signature }
        });
        Wrong { key: Box::new(*by.key()), proof: Proof::Notices(said) }
    };
    let last = state.blocks.size() - 1;
    let wrongs = vec![notices(&others[0]), twice(0, last - 1), notices(&others[1]), twice(1, last)];
    assert!(state.takes(&wrongs, time), "all of them in the step that runs");
    let tx = pay(&state, &[(coins, 0)], vec![pays(90, 0)], 10);
    let b = chosen(&mut state, time, vec![tx], vec![], wrongs.clone());
    assert_eq!((b.header.height, b.txs.len()), (first + money::HOLD + 1, 1));
    assert!(b.wrongs == [wrongs[2].clone(), wrongs[3].clone()], "those that still take something");
    try_on(&mut state, &b, &[]).unwrap();
}

#[test]
fn a_block_is_made_without_the_reports_that_count_no_more_after_the_steps_before_it() {
    let (mut state, coins) = switched();
    // In the last step of a stretch, once both relays were there in the one before it.
    let step = (state.height() / money::STRETCH + 4) * money::STRETCH - 1;
    quick(begins(&state, step), &mut state);
    let says = |by: usize, stretch: u64| {
        let (identity, chain) = (keys::Identity::new(RELAYS[by]), state.checks().chain(&name(by)).unwrap());
        let (key, signature) = (Box::new(*identity.key()), Box::new([0; keys::T_SIGNATURE]));
        let step = *identity.step(chain.until, chain.index(stretch).unwrap());
        let mut report = Report { key, stretch, step, name: name(1 - by), passed: true, signature };
        report.signature = Box::new(identity.report(&report.signed(), [1; 32]));
        report
    };
    let runs = step / money::STRETCH;
    let (old, new, other) = (says(0, runs - 1), says(0, runs), says(1, runs));
    assert!(state.checks().fits(state.height(), &old), "in the step that runs");
    let (time, tx) = (begins(&state, step + 1), pay(&state, &[(coins, 0)], vec![pays(90, 0)], 10));
    let reports = vec![old, new.clone(), new.clone(), other.clone()];
    let b = chosen(&mut state, time, vec![tx], reports, vec![]);
    assert!(b.txs.len() == 1 && b.reports == [new, other], "each once, of the stretch that has just ended");
    try_on(&mut state, &b, &[]).unwrap();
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
    // Just later than its last word, or good for the next block where that one has run out.
    let until = (held.top.1 + 1).max(state.time());
    tx.bond = Some(tx::Bond::Rename(*entry, tx::Claim::linked(&identity, &owner, until, end, [1; 32])));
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
    let end = step + money::HOLD;
    quick(begins(&state, end), &mut state);
    let (mut late, time) = (state.clone(), turn(&state, 1));
    let b = proves(&mut state, time, vec![twice(0, after)]);
    assert_eq!(b.header.height, end, "a later block of the window's last step");
    let total = state.bonds().total();
    taken(&mut state, &b, &[]);
    assert_eq!(state.bonds().total(), total - money::BOND);
    let time = begins(&late, end + 1);
    let b = proves(&mut late, time, vec![twice(0, after)]);
    assert_eq!(refused(&late, &b, &[]), Reject::Wrong, "one step after");
}

/// What follows for the next block has the numbers of so many steps and of none before them.
#[test]
fn a_vote_is_punished_in_the_last_step_that_its_own_is_kept_in_and_in_none_once_that_is_let_go() {
    let ((mut state, _), hold) = (switched(), money::HOLD);
    let first = state.height() + 1;
    let [one, two] = [(0, first), (1, first + 1)].map(|(relay, step)| {
        quick(begins(&state, step), &mut state);
        twice(relay, state.blocks.size() - 1)
    });
    // Whether a block of the next turn may prove it: a copy then takes that.
    let holds = |state: &State, wrong: &Wrong| {
        let (mut state, time) = (state.clone(), turn(state, 1));
        let b = proves(&mut state, time, vec![wrong.clone()]);
        assert_eq!(b.header.height, state.height(), "of the step that runs");
        if state.takes(&b.wrongs, time) {
            taken(&mut state, &b, &[]);
            return true;
        }
        assert_eq!(refused(&state, &b, &[]), Reject::Wrong);
        false
    };
    relayed(begins(&state, first + hold), &mut state, vec![], &[]);
    assert!(holds(&state, &one) && holds(&state, &two));
    // This one lets the first's step go.
    relayed(begins(&state, first + hold + 1), &mut state, vec![], &[]);
    assert!(!holds(&state, &one) && holds(&state, &two));
    relayed(begins(&state, first + hold + hold / 2), &mut state, vec![], &[]);
    assert!(!holds(&state, &one) && !holds(&state, &two));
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
#[cfg_attr(
    not(any(feature = "test-network", feature = "public-test-network")),
    ignore = "with the main network's numbers a word is good no longer than a draw has its name"
)]
fn a_name_no_draw_has_any_more_still_takes_no_word_but_a_later_one() {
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

/// After the step at which relay 0 has its bond back, its owner having asked for that, with the entry and a posting of
/// another bond for the same relay, whose word brings the chain of links `chained(0, 9)`.
fn given_back() -> (State, tx::Entry, Tx) {
    let (mut state, coins) = switched();
    let entry = bonded(&state, 0);
    let leaves = changes(&state, coins, tx::Bond::Leave(entry));
    relayed(turn(&state, 1), &mut state, vec![leaves], &[]);
    let (end, from) = (state.bonds().get(&entry).unwrap().end, state.course().unwrap().anchor().height);
    // Where a term is short enough a place is settled in every step of it.
    if EPOCH <= 20 {
        settle_to(&mut state, end - from - 2);
    }
    quick(begins(&state, end - 1), &mut state);
    assert!(state.bonds().get(&entry).unwrap().live(), "until its period ends");
    relayed(begins(&state, end), &mut state, vec![], &[]);
    let (identity, owner) = (keys::Identity::new(RELAYS[0]), keys::t_address(t_keys(0)));
    // Counted from the last block: the median of the last ones still lies before the gap.
    let until = state.history.back().unwrap().0 + tx::Claim::LASTS / 2;
    let again = posting(&state, 31, tx::Claim::linked(&identity, &owner, until, Some(chained(0, 9)[0]), [1; 32]));
    (state, entry, again)
}

/// Settles the next place, by its link.
fn settle(state: &mut State) {
    let place = state.course().unwrap().draw().place();
    settle_to(state, place + 1);
}

/// Takes a block in the last step in which the chain holds the bond at `entry`, and one in the step after, which gives
/// it back: the first in which it answers for no vote of the step `last`, and none before its second return was to come.
/// That is later where terms have turned short since its first. Relay 1's, posted beside it, may come back there too:
/// where the bond in force has risen past it by the end of their term it is not renewed.
fn returns(state: &mut State, entry: tx::Entry, last: u64) {
    use coinbase::bonds::may;
    let held = state.bonds().get(&entry).unwrap();
    let (by, whole, end) = (held.name, held.value, held.end);
    let due = (last.max(end)..u64::MAX).find(|step| !may(last, *step)).unwrap();
    for (step, there) in [(due - 1, true), (due, false)] {
        let time = begins(state, step);
        let b = made(state, time, vec![], None, &[]);
        taken(state, &b, &[]);
        assert_eq!(state.bonds().get(&entry).is_some(), there, "at step {step}");
        assert_eq!(
            state.bonds().answers(&by, last, step),
            may(last, step).then_some(entry),
            "for a vote, at step {step}"
        );
    }
    let back = state.relays.returned.iter().map(|ret| (ret.entry, ret.index, ret.value));
    let (own, others): (Vec<_>, Vec<_>) = back.partition(|(at, ..)| *at == entry);
    assert_eq!(own, [(entry, 1, whole)], "once, and all of it");
    let beside = bonded(&switched().0, 1);
    assert!(others.iter().all(|(at, ..)| *at == beside), "nor any but the one beside it: {others:?}");
}

#[test]
#[cfg_attr(
    not(any(feature = "test-network", feature = "public-test-network")),
    ignore = "with the main network's numbers it makes more than 20,000 blocks"
)]
fn a_relay_whose_bond_is_given_back_keeps_its_places_and_its_name_waits_for_the_last() {
    let (mut state, entry, again) = given_back();
    let (end, held) = (state.height(), state.bonds().get(&entry).unwrap().clone());
    assert_eq!((held.returning, held.end), (true, end + coinbase::bonds::hold(end)));
    assert!(held.value >= money::BOND && state.relays.returned.is_empty(), "none of it yet: its relay still votes");
    let (first, mut epochs) = (state.course().unwrap().draw().place() / EPOCH, vec![]);
    loop {
        let course = state.course().unwrap();
        if !course.lists(&name(0)) && !course.deals(&name(0)) {
            break;
        }
        let ((place, by), value) = (course.open(u64::MAX).unwrap(), *course.draw().value());
        assert_eq!(state.admits(&again, |_| true), Err(Reject::Relay), "at place {place}");
        epochs.extend((by == Some(name(0))).then_some(place / EPOCH));
        settle(&mut state);
        assert_ne!(*state.course().unwrap().draw().value(), value, "place {place} by its link");
    }
    assert!([first, first + 1].iter().all(|epoch| epochs.contains(epoch)), "it had places in both drawn by then");
    assert!(state.course().unwrap().words(&name(0)).is_empty(), "its links are let go");
    assert_eq!(state.admits(&again, |_| true), Ok(0));
    assert_eq!(state.bonds().get(&entry).map(|held| held.value), Some(held.value), "and its old bond answers on");
}

#[test]
#[cfg_attr(
    not(any(feature = "test-network", feature = "public-test-network")),
    ignore = "with the main network's numbers it makes more than 20,000 blocks"
)]
fn a_relay_posted_again_answers_by_each_of_its_bonds_for_that_one_s_time() {
    let (mut state, old, again) = given_back();
    // The pool it pays from may have just begun: the coins of the first are in it here, and no coin more.
    let mut pools = state.pools_with(again.pool);
    let held = std::mem::take(&mut pools[0]);
    pools[again.pool as usize] += held;
    state.pools = pools;
    while state.course().unwrap().lists(&name(0)) {
        settle(&mut state);
    }
    // The last block it voted after, and the last step a list had it in.
    let (after, last) = (state.blocks.size() - 2, state.height());
    while state.course().unwrap().deals(&name(0)) {
        settle(&mut state);
    }
    let new = again.id();
    relayed(turn(&state, 1), &mut state, vec![again], &[]);
    assert_eq!(bonded(&state, 0), new);
    let from = (state.course().unwrap().draw().place() / EPOCH + 2) * EPOCH;
    let down = |state: &State, place| state.course().unwrap().down(&name(0), place);
    assert_eq!([from - 1, from].map(|place| down(&state, place)), [None, Some(1)]);

    let (mut cut, time) = (state.clone(), turn(&state, 1));
    let b = proves(&mut cut, time, vec![twice(0, after)]);
    taken(&mut cut, &b, &[]);
    let [before, now] = [&state, &cut].map(|state| [old, new].map(|at| state.bonds().get(&at).unwrap().value));
    assert!(now[0] < before[0] && now[1] == before[1], "the bond of then alone is cut");

    while state.course().unwrap().open(u64::MAX).unwrap().1 != Some(name(0)) {
        settle(&mut state);
    }
    let place = state.course().unwrap().draw().place();
    let time = state.course().unwrap().anchor().due(place).next_multiple_of(TURN).max(turn(&state, 1));
    let link_of = |links: &[Link], down: u64| links[usize::try_from(down).unwrap()];
    let with = |link: Link| made(&mut state.clone(), time, vec![], Some(link), &[]);
    assert_eq!(refused(&state, &with(link_of(links(0), place + 1)), &[]), Reject::Link, "of the chain it had");
    let b = with(link_of(&chained(0, 9), down(&state, place).unwrap()));
    taken(&mut state, &b, &[]);

    returns(&mut state, old, last);
    assert_eq!(bonded(&state, 0), new);
}

/// Over the end of two bonds' terms with no block between: relay 0's, which gives it up, and one that stays. Returns
/// their entries too, the step of that end, and the one since which the second is registered.
fn over_both_terms() -> (State, [tx::Entry; 2], [u64; 2]) {
    let (mut state, coins) = switched();
    let gone = bonded(&state, 0);
    let end = state.bonds().get(&gone).unwrap().end;
    // A bond that is renewed whatever the terms: of what is in force at its end, which rises with the supply.
    let value = money::bond_paused(end);
    let third = posts(unshield(&state, 31, vec![], 1), THIRD, value);
    let (leaves, stays) = (changes(&state, coins, tx::Bond::Leave(gone)), third.id());
    relayed(turn(&state, 1), &mut state, vec![leaves, third], &[]);
    let [left, stayed] = [gone, stays].map(|at| state.bonds().get(&at).unwrap());
    let since = stayed.since;
    assert_eq!((left.end, stayed.end), (end, end));
    relayed(begins(&state, end + money::WEEK / 2), &mut state, vec![], &[]);
    (state, [gone, stays], [end, since])
}

#[test]
fn what_falls_due_in_a_gap_longer_than_a_period_is_done_as_of_its_own_step() {
    let (state, entries, [end, since]) = over_both_terms();
    let [given, renewed] = entries.map(|at| state.bonds().get(&at).unwrap());
    // One bond is given back and one renewed, as of that step.
    assert_eq!((given.returning, given.end), (true, end + coinbase::bonds::hold(end)));
    assert!(given.value >= money::BOND && state.relays.returned.is_empty());
    assert_eq!((renewed.live(), renewed.since, renewed.end), (true, since, end + coinbase::bonds::term(end)));
}

#[test]
#[cfg_attr(
    not(any(feature = "test-network", feature = "public-test-network")),
    ignore = "with the main network's numbers it makes more than 20,000 blocks"
)]
fn a_second_return_that_falls_due_in_a_gap_waits_while_a_list_has_its_relay() {
    let (mut state, [gone, stays], [_, since]) = over_both_terms();
    let held = |state: &State, at| state.bonds().get(&at).unwrap().clone();
    let given = held(&state, gone);
    // No place was settled in the gaps.
    relayed(begins(&state, given.end + money::WEEK + 1), &mut state, vec![], &[]);
    assert!(state.course().unwrap().lists(&name(0)));
    let waits = held(&state, gone);
    assert_eq!((waits.returning, waits.value, waits.end), (true, given.value, state.height() + 1));
    while state.course().unwrap().lists(&name(0)) {
        settle(&mut state);
    }
    let last = state.height();
    returns(&mut state, gone, last);
    assert!(held(&state, stays).live() && held(&state, stays).since == since);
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
fn the_calls_of_a_relay_s_block_have_the_steps_of_one_call_however_many_turns_it_has() {
    let (mut state, coins) = switched();
    let split = pay(&state, &[(coins, 0)], vec![pays(45, 0), pays(45, 0)], 10);
    let from = split.id();
    relayed(turn(&state, 1), &mut state, vec![split], &[]);
    // Two calls of so many steps together, the first of half of them.
    let two = |steps: u64| {
        let calls = |(index, most)| {
            let mut tx = pay(&state, &[(from, index)], vec![pays(40, 0)], 5);
            tx.full = Some(tx::Full {
                to: tx::To::New(b"a program".to_vec()),
                words: vec![],
                coins: 0,
                lays: 0,
                gives: vec![],
                back: keys::t_address(t_keys(0)),
                least: (0, vec![]),
                until: u64::MAX,
                most,
                names: full::Names::new(),
            });
            sign(&mut tx, t_keys(0));
            tx
        };
        [(0, steps / 2), (1, steps - steps / 2)].map(calls).into()
    };
    let (all, last) = (chain::TARGET / TURN, state.history.back().unwrap().0);
    for turns in [1, all, 10 * all] {
        let time = turn(&state, turns);
        let most = turns::room(full::BLOCK, last, time).min(100_000_000);
        assert!(turns < all || most == 100_000_000);
        let mut b = made(&mut state.clone(), time, two(most), None, &[]);
        assert!(try_on(&mut state.clone(), &b, &[]).is_ok());
        b.txs = two(most + 1);
        b.header.txs = b.txs_root();
        assert_eq!(refused(&state, &b, &[]), Reject::Steps);
        assert!(state.clone().completes(&mut b, &Machine::here()).is_err(), "nor is it made");
    }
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

/// A payment from the first pool that names `root`, told apart by `n`.
fn naming(state: &State, root: Digest, n: u8) -> Tx {
    let mut tx = spend(state, [[n; 64], [n + 1; 64]], 0);
    (tx.pool, tx.anchor) = (0, root);
    tx
}

/// Whether a payment that names `root` of the first pool could be in a block after the last of `state`.
fn good(state: &State, root: Digest) -> bool {
    match state.admits(&naming(state, root, 91), |_| true) {
        Ok(_) => true,
        Err(why) => {
            assert_eq!(why, Reject::Anchor);
            false
        }
    }
}

/// The time so many `steps` after mined blocks carry payments again, if none is final after the last of `state`.
fn away(state: &State, steps: u64) -> u64 {
    (state.history.back().unwrap().0 + turns::ALONE + steps * chain::TARGET).next_multiple_of(TURN)
}

/// Takes a mined block with `txs`, none of which breaks a rule.
fn alone(time: u64, state: &mut State, txs: Vec<Tx>) {
    let (count, (b, all)) = (txs.len(), back(state, vec![], time, txs));
    assert_eq!(b.txs.len(), count);
    taken(state, &b, &all);
}

/// The same of a relay's block, after which roots of `ANCHORS` steps are kept.
fn again(time: u64, state: &mut State, txs: Vec<Tx>) {
    let (count, link) = (txs.len(), link(state, time));
    let b = made(state, time, txs, link, &[]);
    assert_eq!(b.txs.len(), count);
    taken(state, &b, &[]);
    assert!(state.anchors.list.len() <= ANCHORS);
}

#[test]
fn while_mined_blocks_carry_payments_every_root_is_good_until_the_relays_next_block_has_its_payments() {
    let (mut state, _) = switched();
    let old = state.tree().root();
    let paid = naming(&state, old, 21);
    again(turn(&state, 1), &mut state, vec![paid]);
    // Two roots good at the last final block, one of them older, and then those the mined blocks leave.
    let (last, late) = (state.clone(), ANCHORS as u64 + money::MATURITY + 2);
    let (mut kept, mut roots) = (state.clone(), vec![old, state.tree().root()]);
    for (steps, n) in [(0, 31), (1, 33), (late, 35), (late + 1, 37)] {
        let paid = roots.iter().zip((n..).step_by(20)).map(|(root, n)| naming(&kept, *root, n)).collect();
        alone(away(&last, steps), &mut kept, paid);
        roots.push(kept.tree().root());
    }
    assert!(roots.iter().all(|root| good(&kept, *root)) && !good(&kept, [7; 64]));
    assert_eq!(
        kept.anchors.list.len() as u64,
        last.anchors.list.len() as u64 + kept.height() - last.height(),
        "one a step"
    );

    // The relays' next block, on those or on the last final one, takes them too, and none after it does.
    for (state, roots) in [(&mut kept, &roots[..5]), (&mut state, &roots[..2])] {
        let paid = roots.iter().zip((102..).step_by(20)).map(|(root, n)| naming(&last, *root, n)).collect();
        again(away(&last, late + 2), state, paid);
        assert!(!good(state, roots[0]) && !good(state, roots[1]));
    }
    assert_eq!(
        roots.iter().map(|root| good(&kept, *root)).collect::<Vec<_>>(),
        [false, false, false, false, true, true]
    );
}

#[test]
fn the_roots_let_go_are_taken_back_and_saved_with_the_rest() {
    let (mut state, _) = switched();
    again(turn(&state, 1), &mut state, vec![]);
    let (begun, mut run, mut undos, mut states) = (state.clone(), vec![], vec![], vec![state.clone()]);
    // Mined blocks, two of the relays' after them, and the same again.
    let steps = [(0, false), (1, false), (205, false), (206, true), (207, true), (220, false), (232, true)];
    for (n, (steps, own)) in (21..).step_by(2).zip(steps) {
        let (time, paid) = (away(&begun, steps), vec![naming(&state, state.tree().root(), n)]);
        let link = link(&state, time).filter(|_| own);
        let (b, all) =
            if own { (made(&mut state, time, paid, link, &[]), vec![]) } else { back(&mut state, vec![], time, paid) };
        let mut saved = State::decode(&state.encode()).unwrap();
        undos.push(try_on(&mut state, &b, &all).unwrap());
        try_on(&mut saved, &b, &all).unwrap();
        assert!(saved == state && saved.root() == state.root(), "a node that opens again goes on alike");
        states.push(state.clone());
        run.push((b, all));
    }
    let gone: Vec<bool> = undos.iter().map(|undo| undo.turned.as_ref().unwrap().gone.len() > 1).collect();
    assert_eq!(gone, [false, false, false, true, false, false, true]);
    for (undo, before) in undos.into_iter().zip(&states).rev() {
        state.undo(Undo::decode(&undo.encode()).unwrap());
        assert!(state == *before);
    }
    for ((b, all), after) in run.iter().zip(&states[1..]) {
        try_on(&mut state, b, all).unwrap();
        assert!(state == *after);
    }
}

/// Made-up roots of the first two pools, `each` for an entry and told apart by `n`: two of the first pool, then the
/// other's.
fn made_up(n: u64, each: usize) -> Roots {
    let root = |of: usize| (u32::from(of > 1), hash(Tag::Entry, &[&n.to_le_bytes(), &(of as u64).to_le_bytes()]));
    (0..each).map(root).collect()
}

/// `state` with `entries` in its list of roots, made-up ones of `each` before its newest.
fn long(state: &State, entries: usize, each: usize) -> State {
    let mut state = state.clone();
    let newest = state.anchors.pop_back();
    state.anchors = Anchors::of((1..).map(|n| made_up(n, each)).take(entries - 1).chain(newest).collect());
    state
}

/// `state` with `more` made-up roots in its newest entry, as other blocks of its step would leave them.
fn burst(mut state: State, more: usize) -> State {
    let newest = state.anchors.pop_back().unwrap();
    state.anchors.push_back([newest, made_up(0, more)].concat());
    state
}

/// The time the step after the last of `state` begins at.
fn step_after(state: &State) -> u64 {
    let anchor = state.course().unwrap().anchor();
    (anchor.time + (state.height() + 1 - anchor.height) * chain::TARGET).next_multiple_of(TURN)
}

#[test]
fn past_so_many_entries_the_oldest_leaves_and_a_longer_list_is_not_read() {
    let (mut state, _) = switched();
    again(turn(&state, 1), &mut state, vec![]);
    let (full, next) = (long(&state, ENTRIES - 1, 2), step_after(&state));
    let oldest = full.anchors.list[0][0].1;
    // A step more and all are kept: the relays' block takes a payment on the oldest.
    let paid = naming(&full, oldest, 21);
    again(next, &mut full.clone(), vec![paid]);
    let mut mined = full;
    alone(next, &mut mined, vec![]);
    assert_eq!((mined.anchors.list.len(), good(&mined, oldest)), (ENTRIES, true));
    // The next block still takes one, and then it is gone.
    let paid = naming(&mined, oldest, 21);
    alone(next + chain::TARGET, &mut mined, vec![paid]);
    assert_eq!((mined.anchors.list.len(), good(&mined, oldest)), (ENTRIES, false));

    assert!(State::decode(&long(&state, ENTRIES + 1, 1).encode()).is_none());
}

#[test]
fn past_so_many_roots_the_oldest_leave_within_a_step_too_but_never_the_last_steps() {
    let (mut state, _) = switched();
    again(turn(&state, 1), &mut state, vec![]);
    let next = step_after(&state);
    // As many roots as may be in twice the steps kept: a block of the same step takes a payment on the oldest and has
    // it go.
    let mut full = long(&state, 2 * ANCHORS, ROOTS / (2 * ANCHORS));
    alone(next, &mut full, vec![]);
    let lacks = ROOTS - full.anchors.roots;
    let (mut full, entries, step) = (burst(full, lacks), 2 * ANCHORS + 1, state.height() + 1);
    let oldest = full.anchors.list[0][0].1;
    assert_eq!((full.anchors.list.len(), full.anchors.roots, good(&full, oldest)), (entries, ROOTS, true));
    let paid = naming(&full, oldest, 21);
    alone(next + TURN, &mut full, vec![paid]);
    assert_eq!((full.anchors.list.len(), full.height(), good(&full, oldest)), (entries - 1, step, false));
    assert!(full.anchors.roots <= ROOTS);

    // More roots than that in fewer steps than are kept, and none leaves before there are more.
    let mut full = long(&state, ANCHORS - 1, ROOTS / (ANCHORS - 10));
    let oldest = full.anchors.list[0][0].1;
    for (steps, kept) in [(0, true), (1, false)] {
        alone(next + steps * chain::TARGET, &mut full, vec![]);
        assert_eq!((full.anchors.list.len(), good(&full, oldest)), (ANCHORS, kept));
        assert!(full.anchors.roots > ROOTS);
    }
    assert!(State::decode(&long(&state, ANCHORS + 1, ROOTS / ANCHORS + 1).encode()).is_none(), "more in more steps");
}

/// Only with the test network's openings: the list is empty elsewhere.
#[test]
fn a_pool_sealed_while_no_block_is_final_lets_notes_out_at_its_root_of_then_alone() {
    let Some(&(_, sealed)) = money::OPENINGS.first() else { return };
    let (mut state, _) = switched();
    let (time, height) = state.course().map(|course| (course.anchor().time, course.anchor().height)).unwrap();
    let at = |step: u64| (time + (step - height) * chain::TARGET).next_multiple_of(TURN);
    quick(at(sealed - 20), &mut state);
    let (old, paid) = (state.trees[0].root(), spend_of(&state, 0, 21));
    again(turn(&state, 1), &mut state, vec![paid]);
    let (named, mut kept) = (state.trees[0].root(), state.clone());
    let leaves = |state: &State, root, n| Tx { anchor: root, ..moving(state, 0, n, 5, 1) };

    // A mined block changes the pool before it is sealed: its root of now is good, and the final block's no more.
    let paid = spend_of(&kept, 0, 3);
    alone(at(sealed - 2), &mut kept, vec![paid]);
    alone(at(sealed), &mut kept, vec![]);
    let now = kept.trees[0].root();
    assert!(now != named && kept.anchors.list.iter().flatten().any(|root| *root == (0, named)), "in the list");
    assert_eq!(kept.admits(&leaves(&kept, named, 5), |_| true), Err(Reject::Anchor));
    let out = leaves(&kept, now, 5);
    alone(at(sealed + 1), &mut kept, vec![out]);

    // With those blocks given up the pool is as at the final block.
    let (time, out) = (at(sealed + 1), [old, named].map(|root| leaves(&state, root, 7)));
    let link = link(&state, time);
    let b = made(&mut state, time, out.into(), link, &[]);
    assert_eq!(b.txs.iter().map(|tx| tx.anchor).collect::<Vec<_>>(), [named]);
    taken(&mut state, &b, &[]);
}

#[test]
#[ignore = "a timing: run alone, with --nocapture"]
fn how_long_a_list_of_roots_at_its_longest_takes() {
    let timed = |what: &str, times: u32, step: &mut dyn FnMut()| {
        let start = std::time::Instant::now();
        (0..times).for_each(|_| step());
        println!("{what}: {:.3} ms", start.elapsed().as_secs_f64() * 1e3 / f64::from(times));
    };
    // Past the heights at which the tests make the sets anew at every step.
    let (mut state, _) = switched();
    let anchor = state.course().unwrap().anchor();
    quick((anchor.time + (310 - anchor.height) * chain::TARGET).next_multiple_of(TURN), &mut state);
    let lists = vec![
        ("as with relays", state.clone()),
        ("a year, two roots of each of two pools a step", long(&state, ENTRIES, 4)),
        ("and 300 more in the newest entry", burst(long(&state, ENTRIES - 100, 4), 300)),
        ("as many roots in 400 entries", long(&state, 400, ROOTS / 400)),
    ];
    for (what, state) in lists {
        let (entries, roots, bytes) = (state.anchors.list.len(), state.anchors.roots, state.encode());
        println!("--- {what}: {entries} entries, {roots} roots, {} bytes saved", bytes.len());
        timed("the state's hash", 10, &mut || assert_ne!(state.root(), [0; 64]));
        timed("saved", 5, &mut || drop(std::hint::black_box(state.encode())));
        timed("read again", 5, &mut || assert!(State::decode(&bytes).is_some()));
        timed("copied", 5, &mut || assert_eq!(state.clone().height(), state.height()));
        // A block's shielded payments, each naming a root in the middle or none there is.
        for root in [state.anchors.list[entries / 2][0].1, [7; 64]] {
            let (tx, there) = (naming(&state, root, 21), |found: usize| assert!([0, 100].contains(&found)));
            let looked = || (0..100).filter(|_| state.anchored(std::hint::black_box(&tx))).count();
            timed("the roots of 100 payments", 5, &mut || there(looked()));
            let holds = |roots: &Roots| roots.contains(std::hint::black_box(&(0, root)));
            let searched = || (0..100).filter(|_| state.anchors.list.iter().any(holds)).count();
            timed("and searched for in the list", 1, &mut || there(searched()));
        }
        let mut other = state.clone();
        let (mined, all) = back(&mut other, vec![], step_after(&state), vec![]);
        let own = [turn(&state, 1), step_after(&state)].map(|time| made(&mut other, time, vec![], None, &[]));
        let blocks = [
            ("a mined block a step on", &mined, &all[..]),
            ("a relay's a turn on", &own[0], &all[..0]),
            ("a relay's a step on", &own[1], &all[..0]),
        ];
        for (what, b, all) in blocks {
            let mut undo = None;
            timed(what, 1, &mut || undo = Some(try_on(&mut other, b, all).unwrap()));
            println!("its undo: {} bytes", undo.as_ref().unwrap().encode().len());
            timed("taken back", 1, &mut || other.undo(undo.take().unwrap()));
            assert!(other == state);
        }
    }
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
    let (mut state, _) = switched();
    settle_to(&mut state, 2 * EPOCH + 1);
    let shown = state.relays.votes.places.values().fold((0, 0), |sum, had| (sum.0 + had.0, sum.1 + had.1));
    assert_eq!(shown.0, shown.1, "every place had its link");
}
