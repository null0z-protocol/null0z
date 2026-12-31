//! Relays that make the blocks, on nodes in this process: with the feature `relay-blocks` alone, since no network has a
//! height from which they do.

use super::*;
use crate::made::blank;
use finality::Said;
use money::RELAYS_FROM;
use peer::{Final, Made, Vote};
use std::collections::{BTreeSet, VecDeque};
use turns::{Link, PLACE, SILENT, TURN};

mod earlier;

mod beside;

/// The four relays' identities.
fn relays() -> [keys::Identity; 4] {
    [21, 22, 23, 24].map(|seed| keys::Identity::new([seed; 32]))
}

/// The word of `relay` for its owner, good `until` then, with the end of its links.
fn word(relay: &keys::Identity, until: u64) -> tx::Claim {
    let end = turns::link(&keys::node_name(relay.key()), &relay.links(until), 0);
    tx::Claim::linked(relay, &keys::t_address(&keys::transparent(&[4; 32], 0)), until, Some(*end), [1; 32])
}

/// The posting of a bond for `relay`, with the end of its links. `n` and the number after it tell it apart.
fn bonds(state: &State, n: u8, relay: &keys::Identity) -> Tx {
    let tx = Tx { nullifiers: vec![[n; 64], [n + 1; 64]], ..paying_from(state.tree().root()) };
    posted(tx, word(relay, UNTIL), &keys::transparent(&[4; 32], 0))
}

/// The owner's change of a bond, paid from the first output of the transaction `coin`, which has that `value`.
fn changes(state: &State, (coin, value): (hash::Digest, u64), change: tx::Bond) -> Tx {
    let owner = keys::transparent(&[4; 32], 0);
    let (nullifiers, outputs, proof) = (vec![], vec![], vec![]);
    let (t_inputs, bond) = (vec![input(&owner, coin)], Some(change));
    let t_outputs = vec![tx::TOutput { value: value - 2 * tx::STEP, t_addr: keys::t_address(&owner) }];
    let mut tx = Tx { nullifiers, outputs, proof, t_inputs, t_outputs, bond, ..paying_from(state.tree().root()) };
    tx.fee = 2 * tx::STEP;
    tx.t_inputs[0].signature = keys::t_sign(&owner, &tx.id(), [4; 32]).into();
    tx
}

/// The chain that ends in the anchor. It registers the relays by equal bonds, and once a word may carry the end of a
/// chain of links, a later one of each brings it.
static CHAIN: LazyLock<Vec<Block>> = LazyLock::new(|| chain(false));

/// [`CHAIN`], or one of the same times whose relays check each other in its second period, if they `check`, and hold
/// the pay for that.
fn chain(check: bool) -> Vec<Block> {
    chain_of(check, [1; 4])
}

/// The same, each relay's bond so many `times` the least one.
fn chain_of(check: bool, times: [u64; 4]) -> Vec<Block> {
    let (mut state, owner) = (State::default(), keys::transparent(&[4; 32], 0));
    let to = keys::t_address(&owner);
    let post = |state: &State, n: u8, relay: &keys::Identity, times: u64| {
        let t_outputs = vec![tx::TOutput { value: money::COIN, t_addr: to }];
        let nullifiers = vec![[n; 64], [n + 1; 64]];
        let tx = Tx { nullifiers, t_outputs, ..paying_from(state.tree().root()) };
        posted_by(tx, tx::Claim::new(relay, &to, UNTIL - 1, [1; 32]), &owner, times * money::BOND)
    };
    let brings = |state: &State, posting: hash::Digest, relay: &keys::Identity| {
        changes(state, (posting, money::COIN), tx::Bond::Rename(posting, word(relay, UNTIL)))
    };
    let mut postings = vec![];
    let blocks = (0..RELAYS_FROM).map(|height| {
        let txs: Vec<Tx> = match height {
            FUNDED => {
                let each = (10..).step_by(2).zip(relays()).zip(times);
                each.map(|((n, relay), times)| post(&state, n, &relay, times)).collect()
            }
            money::LINKS_FROM => {
                postings.iter().zip(&relays()).map(|(posting, relay)| brings(&state, *posting, relay)).collect()
            }
            _ => vec![],
        };
        if height == FUNDED {
            postings = txs.iter().map(Tx::id).collect();
        }
        let mut b = next(&state, txs, dated(height));
        if check && (money::WEEK + money::STRETCH..2 * money::WEEK).contains(&height) {
            b.reports = reports(&state);
            b.header.txs = b.txs_root();
        }
        state.apply(&b, &[0; 32], now(), |_| true, &state::Machine::here()).unwrap();
        b
    });
    let blocks: Vec<Block> = blocks.collect();
    assert!(state.bonds().registered().iter().all(|(_, held)| held.links.is_some()));
    blocks
}

/// What each relay says of the one it checked in the stretch that ends as the next block comes, if one does: that it
/// passed.
fn reports(state: &State) -> Vec<Report> {
    let (height, (id, field)) = (state.height(), state.checks().stretch());
    if !height.is_multiple_of(money::STRETCH) {
        return vec![];
    }
    let report = |relay: &keys::Identity| {
        let (me, stretch) = (keys::node_name(relay.key()), height / money::STRETCH - 1);
        let chain = state.checks().chain(&me).unwrap();
        let step = *relay.step(chain.until, chain.index(stretch).unwrap());
        let name = coinbase::checks::lot(&step, id, field, &me).unwrap();
        let (key, signature) = (Box::new(*relay.key()), Box::new([0; keys::T_SIGNATURE]));
        let mut report = Report { key, stretch, step, name, passed: true, signature };
        report.signature = Box::new(relay.report(&report.signed(), [1; 32]));
        report
    };
    relays().iter().map(report).collect()
}

/// The anchor's time.
fn anchor() -> u64 {
    CHAIN[CHAIN.len() - 1].header.time
}

/// The relays and a node that is none, on the chain that ends in the anchor. Their clocks are `late` seconds past its
/// time.
fn begun(name: &str, late: u64) -> Vec<Arc<Test>> {
    begun_on(name, late, &CHAIN)
}

/// The same on a chain of `blocks` of the same times.
fn begun_on(name: &str, late: u64, blocks: &[Block]) -> Vec<Arc<Test>> {
    // One clock for all: a turn of the test network is a second, and to open them all takes longer.
    let clock = i64::try_from(anchor() + late).unwrap() - i64::try_from(now()).unwrap();
    let make = |(at, relay)| opened(&format!("{name}-{at}"), blocks, |_| true, |node| starts(node, relay, clock));
    relays().map(Some).into_iter().chain([None]).enumerate().map(make).collect()
}

/// `node` as the `relay`, if it is one, its clock `clock` seconds ahead of the computer's.
fn starts(mut node: Test, relay: Option<keys::Identity>, clock: i64) -> Test {
    node.clock = clock;
    let Some(relay) = relay else { return node };
    node.identity = relay;
    node.relaying(Some("127.0.0.1:1".parse().unwrap()))
}

/// Has the nodes run, each linked to the one before it. Returns where they listen.
fn run(nodes: &[Arc<Test>]) -> Vec<SocketAddr> {
    let listens = |node: &Arc<Test>| {
        let (listener, node) = (TcpListener::bind("127.0.0.1:0").unwrap(), node.clone());
        let at = listener.local_addr().unwrap();
        thread::spawn(move || node.listen(&listener));
        at
    };
    let places: Vec<SocketAddr> = nodes.iter().map(listens).collect();
    for (node, to) in nodes.iter().skip(1).zip(&places) {
        links(node, *to);
    }
    places
}

/// Waits as [`until`] does, for what a place or more has to pass before.
#[track_caller]
fn within(places: u64, done: impl Fn() -> bool) {
    let start = Instant::now();
    while !done() {
        assert!(start.elapsed() < Duration::from_secs(30 + places * PLACE));
        thread::sleep(Duration::from_millis(50));
    }
}

fn links(node: &Arc<Test>, to: SocketAddr) {
    let node = node.clone();
    thread::spawn(move || node.connect(&to.to_string()));
}

/// Has `node` mine `count` blocks.
fn mines(node: &Test, count: usize) {
    for _ in 0..count {
        assert!(node.mine(&Miner::Shielded(Box::new(MINER.clone())), 1, node.work).unwrap());
    }
}

/// Whether each of `nodes` knows a final block of the `number` or later.
fn at_least(nodes: &[Arc<Test>], number: u64) -> bool {
    nodes.iter().all(|node| last(node) >= Some(number))
}

/// A payment told apart by `with`, whose coins no posting of a relay's bond has spent on this chain (`CHAIN`).
fn pays(node: &Test, with: u8) -> Tx {
    assert!(!(10..18).contains(&with), "the postings' numbers");
    Tx { nullifiers: vec![[with; 64], [with + 100; 64]], proof: vec![with], ..payment(node) }
}

/// Tells `node` of `tx` as a peer does.
fn tells(node: &Test, tx: &Tx) {
    let peer = "127.0.0.1:9".parse().unwrap();
    let _ = node.told_all(Tx::decode(&tx.encode()).unwrap(), mempool::stamp(tx), peer);
}

/// Tells `node` of `tx` as a peer does, so that it waits there, if no other node has told it before.
fn told(node: &Test, tx: &Tx) {
    tells(node, tx);
    assert!(lock(&node.pool).held(&tx.id()).is_some());
}

/// The final block of `node` that holds the payment `tx`.
fn holds(node: &Test, tx: &Tx) -> Option<Block> {
    let forks = lock(&node.forks);
    let last = forks.last()?.at.0;
    let mut ids = (RELAYS_FROM..=last).filter_map(|number| forks.at(usize::try_from(number).unwrap()));
    ids.find_map(|id| forks.block(&id).filter(|block| block.txs.iter().any(|held| held.id() == tx.id())))
}

/// The ID of what spends the notes of `tx` at `node`, found by the notes: a payment that waits there, or else one in a
/// block of its chain. One lock at a time: what waited may be in a block by the second look.
fn spender(node: &Test, tx: &Tx) -> Option<hash::Digest> {
    let same = |held: &Tx| held.nullifiers.iter().any(|spent| tx.nullifiers.contains(spent));
    let state = lock(&node.forks).state().clone();
    let waits = {
        let pool = lock(&node.pool);
        let waiting = pool.template(mempool::Room::of(&state, 0));
        waiting.iter().find(|held| same(held)).map(|held| held.id())
    };
    waits.or_else(|| {
        let forks = lock(&node.forks);
        let mut chain = (usize::try_from(RELAYS_FROM).unwrap()..).map_while(|number| forks.at(number));
        chain.find_map(|id| forks.block(&id)?.txs.iter().find(|held| same(held)).map(Tx::id))
    })
}

/// The place of the draw that the next block settles at `node`, and whose it is.
fn drawn(node: &Test) -> (u64, Option<[u8; 32]>) {
    let forks = lock(&node.forks);
    let course = forks.state().course().unwrap();
    course.open(course.anchor().due(course.draw().place())).unwrap()
}

/// The miner's wallet's view of `node`'s final chain, block by block, each after the first of the relays' taken by a
/// view read from its bytes. It comes to what the node's state says.
fn followed(node: &Test) -> wallet::Ledger {
    let (forks, viewer) = (lock(&node.forks), wallet::Viewer::new(&[9; 32], 1));
    let block = |id: Option<hash::Digest>| forks.light(&id.unwrap()).unwrap();
    let mut ledger = wallet::Ledger::new(viewer.clone());
    for height in 0..RELAYS_FROM {
        assert!(ledger.add(block(forks.mined_at(height)), node.now(), |_, _| [0; 32]), "at {height}");
    }
    for number in RELAYS_FROM..forks.state().blocks() {
        ledger = wallet::Ledger::decode(viewer.clone(), &ledger.encode()).unwrap();
        let next = block(forks.at(usize::try_from(number).unwrap()));
        let (h, taken) = (&next.header, ledger.ran.as_ref().unwrap().course.mined().0);
        let last = if h.difficulty == 0 { forks.header(&h.last).unwrap().height } else { h.height - 1 };
        let mined = (taken + 1..=last).map(|height| block(forks.mined_at(height))).collect();
        ledger.runs(next, mined).unwrap_or_else(|| panic!("the {number}th"));
    }
    let (state, ran) = (forks.state(), ledger.ran.as_ref().unwrap());
    assert!(ledger.relays.bonds == *state.bonds() && ledger.relays.pool == state.relay_pool());
    assert_eq!((ledger.end.id, ledger.end.height, ran.number), (state.tip(), state.height(), state.blocks()));
    assert_eq!(&ran.course, state.course().unwrap());
    ledger
}

/// Has the notices of so many `relays` at `node` count for as long as the test runs: here a relay signs one every two
/// seconds and it counts for six, but a peer takes a new one in only a minute after the last.
fn lists(node: &Test, relays: usize) {
    until(|| lock(&node.notices).len() == relays);
    for notice in lock(&node.notices).iter_mut() {
        let relay = self::relays().into_iter().find(|relay| *relay.key() == *notice.key).unwrap();
        notice.time = node.now() + 500;
        *notice.signature = relay.notice(&notice.signed(), [4; 32]);
    }
}

/// Brings `ledger` up to the last final block of `node`, which listens at `to`, over a link. Returns how many blocks
/// have run then.
fn reads(node: &Test, to: SocketAddr, ledger: &mut wallet::Ledger) -> u64 {
    let last_one = last(node).unwrap();
    let mut link = wallet::Node::connect(TcpStream::connect(to).unwrap(), [7; 64]).unwrap();
    link.apart = 2; // in parts, however short
    assert!(link.follow(ledger, || node.now(), |_, _| [0; 32]).unwrap().is_some(), "a view to save");
    let ran = ledger.ran.as_ref().unwrap().number;
    assert!(ran > last_one && lock(&node.forks).number(&ledger.end.id) == Some(ran - 1));
    ran
}

#[test]
fn relays_make_blocks_beside_a_miner_and_one_that_was_away_comes_to_them() {
    let nodes = begun("making", 0);
    let (four, late) = nodes.split_at(4);
    let places = run(four);
    until(|| at_least(four, RELAYS_FROM - 2));
    assert!(four.iter().all(|node| last(node) == Some(RELAYS_FROM - 2)), "none stands on the anchor yet");
    mines(&nodes[3], 1);
    until(|| at_least(four, RELAYS_FROM));

    // A payment is in a final block of theirs, and mined blocks come in once enough lie on them.
    let tx = pays(&nodes[1], 1);
    nodes[1].submit(Tx::decode(&tx.encode()).unwrap(), mempool::stamp(&tx)).unwrap();
    until(|| four.iter().all(|node| holds(node, &tx).is_some()));
    assert_eq!(holds(&nodes[2], &tx).unwrap().header.difficulty, 0);
    mines(&nodes[3], 8);
    let taken = |node: &Test| lock(&node.forks).state().course().unwrap().mined().0;
    within(2, || four.iter().all(|node| taken(node) > RELAYS_FROM));
    // Places are settled by their links, one after another.
    let place = drawn(&nodes[0]).0;
    within(3, || drawn(&nodes[0]).0 > place + 1);
    let last_one = last(&nodes[0]).unwrap();
    let forks = lock(&nodes[0].forks);
    let made = (RELAYS_FROM..=last_one).filter_map(|number| forks.light(&forks.at(usize::try_from(number).unwrap())?));
    let made: Vec<Block> = made.filter(|block| block.header.difficulty == 0).collect();
    assert!(made.iter().any(|block| block.link.is_some()), "of {}", made.len());
    drop(forks);

    // Far behind: by one proof, the headers back from it, and the blocks.
    knows(&late[0]);
    run(late);
    links(&late[0], places[3]);
    until(|| last(&late[0]) >= Some(last_one) && holds(&late[0], &tx).is_some());
    within(2, || {
        let tips: BTreeSet<_> = nodes.iter().map(|node| lock(&node.forks).last().unwrap().at).collect();
        let mined: BTreeSet<_> = nodes.iter().map(|node| lock(&node.forks).mined_tip()).collect();
        tips.len() == 1 && mined.len() == 1
    });
    // A wallet reads the same chain, and the rewards that came in with the relays' blocks are its own.
    let read = followed(&late[0]);
    assert!(read.notes.iter().any(|(coin, _)| coin.height > RELAYS_FROM), "{} notes", read.notes.len());
    // And over a link, by the proof of the last final one: from the first block, and on from there.
    let mut ledger = wallet::Ledger::new(wallet::Viewer::new(&[9; 32], 1));
    lists(&nodes[0], 4);
    let ran = reads(&nodes[0], places[0], &mut ledger);
    within(1, || last(&nodes[0]) >= Some(ran));
    assert!(reads(&nodes[0], places[0], &mut ledger) > ran);
}

#[test]
fn a_relay_that_is_away_and_one_that_leaves_a_payment_out_stop_no_block() {
    let nodes = begun("absent", 0);
    // The first three are linked, three quarters of the coins; the fourth never comes.
    let three = &nodes[..3];
    run(three);
    until(|| at_least(three, RELAYS_FROM - 2));
    mines(&nodes[2], 1);
    until(|| at_least(three, RELAYS_FROM));
    // The first keeps to itself what it knows of a payment, as if it were still on its first leg.
    let tx = pays(&nodes[1], 1);
    lock(&nodes[0].stem).push((tx.id(), u64::MAX));
    for node in three {
        tells(node, &tx);
        lock(&node.pool).opens(&tx.id(), Instant::now());
        // It waits there, or a block of those told before has brought it.
        assert_eq!(spender(node, &tx), Some(tx.id()));
    }
    until(|| three.iter().all(|node| holds(node, &tx).is_some()));
    // The fourth's place passes without its link.
    let fourth = keys::node_name(relays()[3].key());
    within(20, || drawn(&nodes[0]).1 == Some(fourth));
    let place = drawn(&nodes[0]).0;
    within(3, || three.iter().all(|node| drawn(node).0 > place));
}

#[test]
fn with_half_the_relays_away_mined_blocks_carry_payments_until_they_are_back() {
    let nodes = begun("back", turns::MINED);
    let places = run(&nodes[..2]);
    until(|| nodes[..2].iter().all(|node| lock(&node.voting).len() == 1));
    let tx = pays(&nodes[0], 1);
    for node in &nodes[..2] {
        told(node, &tx);
    }
    // Nothing is final after the block the votes begin with, and that is old: the next mined block carries payments.
    mines(&nodes[1], 1);
    let holds_it = |node: &Test| {
        let forks = lock(&node.forks);
        forks.light(&forks.state().tip()).is_some_and(|block| block.header.difficulty > 0 && block.txs.len() == 1)
    };
    until(|| nodes[..2].iter().all(|node| holds_it(node)));
    mines(&nodes[1], 2);
    assert!(nodes[..2].iter().all(|node| last(node).is_none()));
    // The third brings three quarters of the coins: what was mined meanwhile is final, and then relays' blocks go on.
    let third = run(&nodes[2..3])[0];
    links(&nodes[2], places[1]);
    until(|| at_least(&nodes[..3], RELAYS_FROM + 1));
    until(|| nodes[..3].iter().all(|node| holds(node, &tx).is_some()));
    let relayed = |node: &Test| {
        let forks = lock(&node.forks);
        let last = forks.last().and_then(|last| forks.header(&last.at.1));
        last.is_some_and(|last| last.difficulty == 0)
    };
    until(|| nodes[..3].iter().all(|node| relayed(node)));
    followed(&nodes[2]);
    lists(&nodes[2], 3);
    reads(&nodes[2], third, &mut wallet::Ledger::new(wallet::Viewer::new(&[9; 32], 1)));
}

/// An hour after the last final block mined blocks carry payments, and no second before. Once relays are back the last
/// of them that has another on it is final. The one after it is given up, and its payment, sent again as a wallet does,
/// is in a relay's block. Each is paid once, also after the reward for the block given up has come in.
#[test]
fn what_mined_blocks_carried_while_relays_were_away_is_paid_once_whichever_of_them_are_given_up() {
    let nodes = begun("hour", 0);
    let clock = |since: u64| nodes.iter().for_each(|node| node.set.store(anchor() + since, Relaxed));
    for node in &nodes[..3] {
        stands_proven(node);
    }
    clock(turns::MINED - 1);
    let places = run(&nodes[..2]);
    until(|| nodes[..2].iter().all(|node| lock(&node.voting).len() == 1));
    let [first, second] = [1, 2].map(|with| pays(&nodes[0], with));
    let tells = |to: &[Arc<Test>], tx: &Tx| to.iter().for_each(|node| told(node, tx));
    let mined_with = || {
        mines(&nodes[1], 1);
        let tip = lock(&nodes[1].forks).mined_tip().unwrap();
        until(|| lock(&nodes[0].forks).mined_tip() == Some(tip));
        let block = lock(&nodes[0].forks).light(&tip).unwrap();
        (tip, block.txs.iter().map(Tx::id).collect::<Vec<_>>())
    };
    tells(&nodes[..2], &first);
    assert!(mined_with().1.is_empty(), "the hour is not over");
    clock(turns::MINED);
    let (grown, held) = mined_with();
    assert_eq!(held, [first.id()]);
    tells(&nodes[..2], &second);
    clock(turns::MINED + chain::TARGET);
    assert_eq!(mined_with().1, [second.id()]);

    // Each of the two has voted in the first round, for what it had then. Half the coins end no round, so for longer
    // than several rounds take, a round's three waits being less than a second here, no block is final and none is a
    // relay's.
    until(|| nodes[..2].iter().all(|node| !own(node).is_empty()));
    let stays = |node: &Test| {
        let tip = {
            let forks = lock(&node.forks);
            forks.header(&forks.state().tip()).unwrap().difficulty
        };
        tip > 0 && last(node) == Some(RELAYS_FROM - 1) && own(node).iter().all(|(round, _)| *round == 0)
    };
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(6) {
        assert!(nodes[..2].iter().all(|node| stays(node)));
        thread::sleep(Duration::from_millis(50));
    }
    // Those votes stand as the third comes. It has the mined blocks by then, and what the three vote for in the end is
    // the one with another on it.
    let mined = lock(&nodes[0].forks).mined();
    for height in RELAYS_FROM..mined {
        let block = {
            let forks = lock(&nodes[0].forks);
            forks.block(&forks.mined_at(height).unwrap()).unwrap()
        };
        lock(&nodes[2].forks).add(&block, |_, _| [0; 32], nodes[2].now(), |_| true).unwrap();
    }
    run(&nodes[2..3]);
    links(&nodes[2], places[1]);
    // How many final blocks hold each.
    let paid = |node: &Test| paid(node, [&first, &second]);
    // The clocks stand still, so relays make one block and no more.
    until(|| at_least(&nodes[..3], RELAYS_FROM + 1));
    for node in &nodes[..3] {
        assert_eq!(lock(&node.forks).at(usize::try_from(RELAYS_FROM).unwrap()), Some(grown));
        assert_eq!((last(node), paid(node)), (Some(RELAYS_FROM + 1), [1, 0]));
    }
    tells(&nodes[..3], &second);
    clock(turns::MINED + chain::TARGET + TURN);
    until(|| nodes[..3].iter().all(|node| paid(node) == [1, 1]));

    // With so many on it a relay's block takes the one given up in.
    mines(&nodes[1], usize::try_from(forks::RIPE).unwrap());
    let tip = lock(&nodes[1].forks).mined_tip();
    until(|| nodes[..3].iter().all(|node| lock(&node.forks).mined_tip() == tip));
    clock(turns::MINED + chain::TARGET + 2 * TURN);
    let taken = |node: &Test| lock(&node.forks).state().course().unwrap().mined().0;
    until(|| nodes[..3].iter().all(|node| taken(node) + 1 == mined));
    assert!(nodes[..3].iter().all(|node| paid(node) == [1, 1]));
    followed(&nodes[0]);
}

/// How many of the final blocks of `node` since relays make them hold each of `txs`.
fn paid<const N: usize>(node: &Test, txs: [&Tx; N]) -> [usize; N] {
    let forks = lock(&node.forks);
    let numbers = RELAYS_FROM..=forks.last().unwrap().at.0;
    let ids = numbers.filter_map(|number| forks.at(usize::try_from(number).unwrap()));
    let held: Vec<_> = ids.flat_map(|id| forks.light(&id).unwrap().txs).map(|tx| tx.id()).collect();
    txs.map(|tx| held.iter().filter(|id| **id == tx.id()).count())
}

/// The votes stop two blocks before relays are to make them, for so long that the first mined ones from there on carry
/// a payment each. As the relays are back, the last of the mined that has another on it is final: the anchor, the first
/// after it or the second. Theirs go on from there, and what the one given up carried is paid in one of theirs.
#[test]
fn relays_that_come_back_as_they_are_to_make_blocks_go_on_from_the_mined_ones_that_took_the_first_places() {
    let [early, before] = [3, 2].map(|back| &CHAIN[CHAIN.len() - back].header);
    let opens = turns::opens(Some(before));
    for count in 1..=3 {
        let nodes = begun(&format!("first-{count}"), 0);
        let (three, miner) = (&nodes[..3], &nodes[4]);
        let clock = |since: u64| nodes.iter().for_each(|node| node.set.store(opens + since, Relaxed));
        clock(0);
        let shows = proof((RELAYS_FROM - 3, early.id()), before.id(), &relays()[..3]).encode();
        for node in three.iter().chain([miner]) {
            knows(node);
            let marked = lock(&node.forks).finish(&before.id(), &shows, finals::BACK, node.now(), |_| true);
            assert!(matches!(marked, Ok(forks::Finished::Final(_))));
            decides(node, &before.id());
        }

        let txs = [1, 2, 3].map(|with| pays(miner, with));
        let grows = |n: u64| {
            clock(n * chain::TARGET);
            let tx = &txs[usize::try_from(n).unwrap()];
            told(miner, tx);
            mines(miner, 1);
            let forks = lock(&miner.forks);
            let block = forks.block(&forks.mined_tip().unwrap()).unwrap();
            assert_eq!((block.header.height, block.header.last), (RELAYS_FROM + n, before.id()));
            assert_eq!(block.txs.iter().map(Tx::id).collect::<Vec<_>>(), [tx.id()]);
            block
        };
        let way: Vec<Block> = (0..count).map(grows).collect();
        for node in three {
            for block in &way {
                assert_eq!(lock(&node.forks).add(block, |_, _| [0; 32], node.now(), |_| true), Ok(true));
            }
        }

        // The clocks stand still, so relays make one block and no more.
        run(three);
        let (number, end) = (RELAYS_FROM + count - 2, way[way.len() - 1].header.prev);
        until(|| at_least(three, number + 1));
        let times = |all: bool| [0, 1, 2].map(|n| usize::from(n + 1 < count || all && n < count));
        for node in three {
            assert_eq!((last(node), paid(node, txs.each_ref())), (Some(number + 1), times(false)), "{count} mined");
            let forks = lock(&node.forks);
            assert_eq!(forks.at(usize::try_from(number).unwrap()), Some(end), "{count} mined");
            let next = forks.header(&forks.last().unwrap().at.1).unwrap();
            assert_eq!((next.difficulty, next.prev), (0, end));
        }
        for node in three {
            told(node, &txs[way.len() - 1]);
        }
        clock((count - 1) * chain::TARGET + TURN);
        until(|| three.iter().all(|node| paid(node, txs.each_ref()) == times(true)));
        followed(&nodes[0]);
    }
}

/// Sets the clock of `node` to where `step` begins.
fn at_step(node: &Test, step: u64) {
    node.set.store(anchor() + (step + 1 - RELAYS_FROM) * chain::TARGET, Relaxed);
}

/// A node, or the first relay's, on the chain whose relays hold pay. It has mined a block some way after the anchor,
/// for a payment names a root of no more than so many steps before, and that block is final.
fn well_after(name: &str, relay: Option<keys::Identity>) -> Arc<Test> {
    well_after_with(Machine::here(), name, relay)
}

/// The same, whose calls to contracts `machine` runs.
fn well_after_with(machine: Machine, name: &str, relay: Option<keys::Identity>) -> Arc<Test> {
    static PAID: LazyLock<Vec<Block>> = LazyLock::new(|| chain(true));
    let node = opened_with(machine, name, &PAID, |_| true, |node| starts(node, relay, 0));
    at_step(&node, 180);
    mines(&node, 1);
    let mined = lock(&node.forks).state().tip();
    decides(&node, &mined);
    node
}

/// The block that `node`, the first relay's, makes at the time its clock stands at, once it has proposed it.
fn offers(node: &Test) -> Block {
    let own = || {
        let forks = lock(&node.forks);
        lock(&node.making).proposal(&forks, node.now(), 0)
    };
    until(|| {
        node.makes();
        own().is_some()
    });
    let id = own().unwrap();
    let vote = votes(node, &relays()[0], 0, Said::Proposal(id, None));
    let mut forks = lock(&node.forks);
    node.proposes(&mut forks, &vote).unwrap();
    forks.block(&id).unwrap()
}

/// The proof takes back pay that is held in the step that runs, and no more after those that pass before the block.
#[test]
fn a_proof_that_the_steps_before_a_block_outdate_costs_it_no_payment() {
    use coinbase::wrong::{PLACE, Proof, ROUTE, Said as Notice, signed};
    for relay in [None, Some(0)] {
        let name = format!("outdated-{}", if relay.is_some() { "relay" } else { "miner" });
        let node = well_after(&name, relay.map(|at: usize| self::relays().into_iter().nth(at).unwrap()));
        let (tx, step) = (pays(&node, 1), 2 * money::WEEK + money::HOLD + 1);
        told(&node, &tx);
        at_step(&node, step);
        let owed = |relay: &keys::Identity, height: Option<u64>| {
            let (forks, name) = (lock(&node.forks), keys::node_name(relay.key()));
            forks.state().bonds().owed(&name, height.unwrap_or(forks.state().height()))
        };
        let paid = relays().into_iter().find(|relay| owed(relay, None) > 0).unwrap();
        assert_eq!(owed(&paid, Some(step)), 0);
        let said = [1, 2].map(|route| {
            let (bond, place, route, time) = ([1; 64], [2; PLACE], Box::new([route; ROUTE]), node.now());
            let signature = Box::new(paid.notice(&signed(&bond, &place, &route, time), [5; 32]));
            Notice { bond, place, route, time, signature }
        });
        lock(&node.wrongs).push(Wrong { key: Box::new(*paid.key()), proof: Proof::Notices(said) });
        assert_eq!(node.carries(lock(&node.forks).state(), step, node.now()).1.len(), 1);

        let b = if relay.is_none() {
            mines(&node, 1);
            let forks = lock(&node.forks);
            forks.block(&forks.state().tip()).unwrap()
        } else {
            offers(&node)
        };
        assert_eq!(b.txs.iter().map(Tx::id).collect::<Vec<_>>(), [tx.id()], "{name}");
        assert!(b.wrongs.is_empty() && lock(&node.wrongs).len() == 1, "it still waits here");
    }
}

/// A payment that takes three quarters of the coins out of the shielded pools: what was left of the window that runs
/// has room for it, and the next as it begins has not.
fn leaves_most(node: &Test) -> Tx {
    let value = lock(&node.forks).state().pool() / 4 * 3;
    Tx { t_outputs: vec![tx::TOutput { value, t_addr: keys::t_address(&PAYER) }], ..pays(node, 1) }
}

/// A window of the limit on leaving begins among the steps, with less room than was left in the one before: a rule of
/// the block as a whole, which no payment breaks by itself.
#[test]
fn a_mined_block_that_breaks_a_rule_with_its_payments_is_mined_without_them() {
    let node = well_after("without", None);
    let tx = leaves_most(&node);
    told(&node, &tx);
    at_step(&node, money::WINDOW + 1);
    mines(&node, 1);
    let tried = |of: &made::Tried, holds: bool| of.2 == [tx.id()] && !holds;
    assert!(lock(&node.tried).as_ref().is_some_and(|(of, holds)| tried(of, *holds)), "with it a rule is broken");
    let forks = lock(&node.forks);
    let b = forks.block(&forks.state().tip()).unwrap();
    assert!(b.header.difficulty > 0 && b.header.state != [0; 64] && b.txs.is_empty(), "of the kind that may carry one");
    assert_eq!(forks.state().height(), money::WINDOW + 1);
    drop(forks);
    mines(&node, 1);
}

/// So does a relay's, and no voter misses that payment in it, as one would another.
#[test]
fn a_relay_s_block_that_breaks_a_rule_with_its_payments_is_proposed_without_them() {
    let node = well_after("without-relay", relays().into_iter().next());
    let (large, small) = (leaves_most(&node), pays(&node, 2));
    told(&node, &large);
    at_step(&node, money::WINDOW + 1);
    let b = offers(&node);
    assert!(b.header.difficulty == 0 && b.txs.is_empty());
    let (before, mut after) = {
        let forks = lock(&node.forks);
        (forks.header(&b.header.prev).unwrap().time, forks.state().clone())
    };
    after.relayed(&b, &[], b.header.time, |_| true, &state::Machine::here()).unwrap();
    let missed = |tx: &Tx| {
        told(&node, tx);
        let (mut pool, now) = (lock(&node.pool), Instant::now());
        pool.opens(&tx.id(), now);
        pool.left_out(&b, before, &after, now)
    };
    assert!(missed(&large).is_empty(), "the window has no room for it");
    assert_eq!(missed(&small), [small.id()]);
}

/// Red if a payment that the program fails on is in the next block too that a miner or a relay makes, or waits no more.
#[test]
fn a_payment_the_program_fails_on_is_left_out_of_the_next_block_which_is_final_and_waits_on() {
    for relay in [None, relays().into_iter().next()] {
        let (mines_it, name) = (relay.is_none(), if relay.is_some() { "fault-relay" } else { "fault-miner" });
        let machine = Machine::reached(|| -> io::Result<(TcpStream, TcpStream)> { panic!("a machine that fails") });
        let node = well_after_with(machine, name, relay);
        // What the next block carries, made at the `step` and final then.
        let carries = |step: u64| {
            at_step(&node, step);
            let b = if mines_it {
                mines(&node, 1);
                let forks = lock(&node.forks);
                forks.block(&forks.state().tip()).unwrap()
            } else {
                offers(&node)
            };
            decides(&node, &b.header.id());
            node.settled(&lock(&node.forks));
            b.txs.iter().map(Tx::id).collect::<Vec<_>>()
        };
        let coin = gives_coin(&node, 1);
        told(&node, &coin);
        assert_eq!(carries(210), [coin.id()], "{name}");
        // A call, which has the machine fail, and a payment beside it: nobody knows which of the two it was.
        let both = [spends(&node, &coin, 1, Some(400)), pays(&node, 2)];
        for tx in &both {
            told(&node, tx);
        }
        assert_eq!(carries(240), [[0; 64]; 0], "{name}");
        let next = pays(&node, 3);
        told(&node, &next);
        assert_eq!(carries(270), [next.id()], "{name}");
        assert!(both.iter().all(|tx| lock(&node.pool).held(&tx.id()).is_some()), "{name}: another's may hold them");
        assert_eq!(lock(&node.faulty).len(), 2);
    }
}

#[test]
fn what_was_found_of_a_mined_block_with_payments_is_kept_until_another_is_to_be_mined() {
    let node = alone("tried", turns::MINED + 1);
    let carries = || node.template(&Miner::Shielded(Box::new(MINER.clone()))).unwrap().unwrap().0.txs.len();
    told(&node, &pays(&node, 1));
    assert_eq!(carries(), 1);
    lock(&node.tried).as_mut().unwrap().1 = false;
    assert_eq!(carries(), 0, "the same one is not tried again");
    told(&node, &pays(&node, 2));
    assert_eq!(carries(), 2);
}

#[test]
fn a_wallet_lets_a_payment_go_for_its_age_only_after_a_relay_s_block() {
    let nodes = begun("aged", 0);
    let (mut ledger, mut state) = (followed(&nodes[0]), lock(&nodes[0].forks).state().clone());
    let (tx, other) = (pays(&nodes[0], 1), pays(&nodes[0], 2));
    ledger.sent.push(wallet::Sent::of(&tx, state.height()));
    // The next block, so many steps after the anchor: whether one after it could hold the payment, and if it waits.
    let mut takes = |own: bool, steps: u64, txs: Vec<Tx>| {
        let (last, id) = state.course().unwrap().mined();
        let mut b = blank(anchor() + steps * chain::TARGET, if own { id } else { [0; 64] });
        b.txs = txs;
        if !own {
            let reward = (MINER.clone(), money::reward(last + 1));
            b.coinbase = coinbase::pay(last + 1, &[reward], [1; 32]);
            (b.header.height, b.header.prev, b.header.difficulty) = (last + 1, id, 1);
        }
        let machine = state::Machine::here();
        state.completes(&mut b, &machine).unwrap();
        let brought = [&b];
        state.relayed(&b, &brought[usize::from(own)..], b.header.time, |_| true, &machine).unwrap();
        ledger.runs(b, vec![]).unwrap();
        (state.still_admits(&tx).is_ok(), !ledger.sent.is_empty())
    };
    let (alone, long) = (turns::ALONE / chain::TARGET, (state::ANCHORS + wallet::SETTLED) as u64);
    assert_eq!(takes(false, alone, vec![other]), (true, true));
    assert_eq!(takes(false, alone + long + 1, vec![]), (true, true), "the root it names is good for as long");
    assert_eq!(takes(true, alone + long + 2, vec![]), (false, false));
}

/// Payments that name the root the anchor left wait while relays make no block, for a step more than it takes until
/// mined blocks carry payments (`turns::MINED`) and for more steps than a root is kept (`state::ANCHORS`). The relays'
/// next block has the one that is there as it is made. Another is good after the shorter time still, and through the
/// wait after that block too (`turns::ALONE`). After the longer time no node keeps it, and its wallet can pay again
/// with the same coins.
#[test]
fn a_payment_that_waits_through_a_gap_is_in_the_relays_next_block_or_is_let_go_and_can_be_made_anew() {
    let ([mined, alone], kept) = ([turns::MINED, turns::ALONE].map(|wait| wait / chain::TARGET), state::ANCHORS as u64);
    for (name, steps, gone) in [("waits-mined", mined + 1, false), ("waits-long", kept + 30, true)] {
        let nodes = begun(name, 2);
        let order = nodes[..4].iter().map(|node| stands(node)).collect::<Vec<_>>().swap_remove(0);
        let maker = &nodes[order[0]];
        let (mut ledger, [first, other]) = (followed(maker), [21, 22].map(|n| pays(maker, n)));
        ledger.sent.extend([&first, &other].map(|tx| wallet::Sent::of(tx, RELAYS_FROM - 1)));
        told(maker, &first);
        at_step(maker, RELAYS_FROM - 1 + steps);
        let b = proposal(maker);
        assert_eq!(b.txs.iter().map(Tx::id).collect::<Vec<_>>(), [first.id()]);
        // It comes with the block made, and waits as one that the block had no room for.
        told(maker, &other);
        let shows = proof(lock(&maker.votes).after(), b.header.id(), &relays()[..3]);
        maker.proves(&shows, "127.0.0.1:9".parse().unwrap()).unwrap();
        assert_eq!(last(maker), Some(RELAYS_FROM));
        ledger.runs(b, vec![]).unwrap();
        let waits = lock(&maker.pool).held(&other.id()).is_some();
        assert_eq!((waits, ledger.sent.len()), (!gone, usize::from(!gone)));
        let paid = if gone { Tx { anchor: ledger.anchor_of(0), ..pays(maker, 22) } } else { other };
        at_step(maker, RELAYS_FROM + steps + alone);
        assert_eq!(makes(maker, &[&paid], None).txs.len(), 1);
    }
}

/// Makes the block `id` final at `node`, if it is not in its folder as that, whose next decision then begins.
fn decides(node: &Test, id: &hash::Digest) {
    let mut forks = lock(&node.forks);
    if forks.last().is_none_or(|last| last.at.1 != *id) {
        assert!(matches!(forks.finish(id, &[], finals::BACK, node.now(), |_| true), Ok(forks::Finished::Final(_))));
    }
    let mut votes = lock(&node.votes);
    drop(node.named(&mut forks, &mut votes));
}

/// A relay's block on `node`'s last final one, of its clock's time, with `txs` and `link`.
fn makes(node: &Test, txs: &[&Tx], link: Option<Link>) -> Block {
    proves(node, txs, link, &[])
}

/// The same with those of the `wrongs` that hold.
fn proves(node: &Test, txs: &[&Tx], link: Option<Link>, wrongs: &[Wrong]) -> Block {
    let (mut forks, time) = (lock(&node.forks), node.now());
    let last = forks.ripest().unwrap();
    let make = |state: &mut State, machine: &state::Machine| {
        let mut b = blank(time.saturating_sub(TURN - 1).next_multiple_of(TURN), last);
        (b.txs, b.link) = (txs.iter().map(|tx| Tx::decode(&tx.encode()).unwrap()).collect(), link);
        b.wrongs = wrongs.to_vec();
        state.completes(&mut b, machine).unwrap();
        Some(b)
    };
    let (b, refused) = forks.makes(time, |_| true, make).unwrap().unwrap();
    assert_eq!(refused, None);
    b
}

/// Has a peer send `message` to `node`.
fn says(node: &Test, message: Message) -> io::Result<()> {
    says_at("127.0.0.1:9", node, message)
}

/// The same of the peer at `at`.
fn says_at(at: &str, node: &Test, message: Message) -> io::Result<()> {
    let mut peer = Peer::new(&lock(&node.forks)).0;
    node.made_said(at.parse().unwrap(), &mut peer, message)
}

/// What `relay` says in the `round` of the decision that `node` is at.
fn votes(node: &Test, relay: &keys::Identity, round: u32, said: Said) -> Vote {
    let (after, message) = (lock(&node.votes).after(), finality::Message { round, said });
    let mut vote = Vote { relay: keys::node_name(relay.key()), after, message, signature: Box::new([0; _]) };
    *vote.signature = relay.vote(&vote.signed(), [3; 32]);
    vote
}

/// Has `node` ask for `b`, whoever proposes it, and sends it that.
fn proposes(node: &Test, b: Block) -> hash::Digest {
    lock(&node.making).proves(Some(b.header.id()), None);
    brings(node, b)
}

/// Sends `node` the block `b`, and then the payments of it that do not wait there.
fn brings(node: &Test, b: Block) -> hash::Digest {
    let id = b.header.id();
    let waits = |tx: &Tx| lock(&node.pool).held(&tx.id()).is_some();
    let others: Vec<Tx> = b.txs.iter().filter(|tx| !waits(tx)).filter_map(|tx| Tx::decode(&tx.encode())).collect();
    says(node, Message::Made(Box::new(Made::of(b)))).unwrap();
    if !others.is_empty() {
        says(node, Message::Payments(id, others)).unwrap();
    }
    id
}

/// Gives `node` the relays' keys: they come with their notices, no two of a relay within a minute.
fn knows(node: &Test) {
    lock(&node.known).extend(relays().map(|relay| (keys::node_name(relay.key()), Box::new(*relay.key()))));
}

/// Whether `node` as a voter would have the block `id`.
fn takes(node: &Test, id: &hash::Digest) -> bool {
    let forks = lock(&node.forks);
    lock(&node.making).fresh(id, &forks, node.now(), 0)
}

/// The node that is no relay, by itself: the anchor is final there and its clock stands `late` seconds after it.
fn alone(name: &str, late: u64) -> Arc<Test> {
    let node = begun(name, 0).pop().unwrap();
    node.set.store(anchor() + late, Relaxed);
    decides(&node, &CHAIN[CHAIN.len() - 1].header.id());
    node
}

/// The same with the proof that the anchor is final, and `count` mined blocks after it. Each carries its reward alone:
/// it names the anchor and lies within the hour after it.
fn alone_beside(name: &str, late: u64, count: usize) -> Arc<Test> {
    let (node, last) = (begun(name, 0).pop().unwrap(), CHAIN[CHAIN.len() - 1].header.id());
    node.set.store(anchor() + late, Relaxed);
    proven(&node);
    decides(&node, &last);
    for _ in 0..count {
        mines(&node, 1);
        let forks = lock(&node.forks);
        let header = forks.header(&forks.mined_tip().unwrap()).unwrap();
        assert!(header.last == last && header.time < anchor() + turns::MINED);
        assert_eq!((header.state, forks.state().tip()), ([0; 64], last), "it runs no code");
    }
    node
}

/// The node runs in the folder and is on the whole chain all along: only what is final counts.
#[test]
fn a_relay_s_word_has_its_links_once_the_last_final_block_in_its_folder_is_one_that_takes_them() {
    let node = opened("word", &CHAIN, |_| true, |node| starts(node, None, 0));
    let dir = |name: &str| std::env::temp_dir().join(format!("coin-node-{}-{name}", std::process::id()));
    let owner = keys::t_address(&keys::transparent(&[4; 32], 0));
    // Whether the word has them, and what is said if it has none.
    let made = |dir: &Path| {
        let word = crate::word(dir, &tx::address::t_text(&owner)).unwrap().unwrap();
        let bytes = ::rpc::unhex(&::rpc::parse(&format!(r#""{word}""#)).unwrap()).unwrap();
        let claim = tx::Claim::decode(&mut &bytes[..], bytes.len() > tx::Claim::LEN).unwrap();
        assert!(claim.holds(&owner));
        let relay = crate::identity(dir).unwrap();
        let end = *turns::link(&keys::node_name(relay.key()), &relay.links(claim.until), 0);
        assert!(claim.end.as_ref().is_none_or(|own| **own == end), "its own");
        (claim.end.is_some(), crate::unlinked(dir).unwrap())
    };
    let lacks = |dir: &Path, last: &str| {
        let what = "this word carries no links for the draw: start the node, let it catch up with the chain and make the \
                    word again, from block";
        (false, Some(format!("{what} {} on (the last final block in {} is {last})", money::LINKS_FROM, dir.display())))
    };
    let files = || {
        let files = std::fs::read_dir(dir("word")).unwrap().map(Result::unwrap);
        files.map(|file| (file.file_name(), file.metadata().unwrap().modified().unwrap())).collect::<Vec<_>>()
    };
    let (new, own) = (dir("word-new"), dir("word"));
    std::fs::create_dir_all(&new).unwrap();
    assert_eq!(made(&new), lacks(&new, "none yet"), "no chain");
    assert_eq!(made(&own), lacks(&own, "none yet"), "nothing is final");
    let below = money::LINKS_FROM - 1;
    for (height, says) in
        [(below, lacks(&own, &below.to_string())), (below + 1, (true, None)), (below + 2, (true, None))]
    {
        let id = CHAIN[usize::try_from(height).unwrap()].header.id();
        let ends = lock(&node.forks).finish(&id, &[], finals::BACK, now(), |_| true);
        assert!(matches!(ends, Ok(forks::Finished::Final(_))));
        let before = files();
        assert_eq!(made(&own), says, "{height}");
        assert!(files() == before, "it writes nothing there");
    }
}

#[test]
fn a_payment_all_know_of_that_is_left_out_refuses_one_decision_s_blocks_and_none_once_time_was_lost() {
    let node = alone("left-out", 1); // no place of the draw is open for the four turns after
    let [known, later, other, last] = [1, 2, 3, 4].map(|with| pays(&node, with));
    let long_ago = Instant::now().checked_sub(Duration::from_secs(60)).unwrap();
    told(&node, &known);
    lock(&node.pool).opens(&known.id(), long_ago);
    // One that spends the coins of what a block holds is no reason.
    let rival = Tx { proof: vec![9], fee: 2 * tx::STEP, ..pays(&node, 3) };
    told(&node, &rival);
    lock(&node.pool).opens(&rival.id(), long_ago);
    let whole = proposes(&node, makes(&node, &[&known, &other], None));
    assert!(takes(&node, &whole), "it has what all know of");
    let without = proposes(&node, makes(&node, &[&other], None));
    let empty = proposes(&node, makes(&node, &[], None));
    assert!(!takes(&node, &without) && !takes(&node, &without) && !takes(&node, &empty));
    // In the next decision that payment is no reason any more, and another is, if the last ones took a round each. One
    // whose proof is not here may have taken any time.
    let settles = |id: &hash::Digest| {
        decides(&node, id);
        let number = lock(&node.forks).last().unwrap().at.0;
        lock(&node.making).begins(number, Duration::ZERO);
    };
    settles(&without);
    node.set.store(anchor() + 2, Relaxed);
    let after = proposes(&node, makes(&node, &[&last], None));
    assert!(takes(&node, &after));
    told(&node, &later);
    lock(&node.pool).opens(&later.id(), long_ago);
    settles(&after);
    node.set.store(anchor() + 3, Relaxed);
    let more = pays(&node, 5);
    let left = |node: &Test| proposes(node, makes(node, &[&more], None));
    let id = left(&node);
    assert!(!takes(&node, &id));
    // Not once the last decisions took too long, or nobody knows how long.
    let number = lock(&node.forks).last().unwrap().at.0;
    lock(&node.making).begins(number + 1, Duration::from_secs(60));
    let id = left(&node);
    assert!(takes(&node, &id));
    decides(&node, &id);
    node.set.store(anchor() + 4, Relaxed);
    let new = pays(&node, 6);
    told(&node, &new);
    lock(&node.pool).opens(&new.id(), long_ago);
    let left = |node: &Test| proposes(node, makes(node, &[&pays(node, 7)], None));
    let id = left(&node);
    assert!(takes(&node, &id), "the block before this one has no proof here");
    lock(&node.making).begins(number + 2, Duration::ZERO);
    let id = left(&node);
    assert!(!takes(&node, &id), "it would be a reason");
}

/// From the block on that brings its word, and the same once relays make the blocks. If the word changes before that the
/// chain is the new one's, a bond taken off has none, and a new one its own.
#[test]
fn a_relay_s_links_are_hashed_before_relays_make_the_blocks_and_are_those_of_its_last_word() {
    let from = usize::try_from(money::LINKS_FROM).unwrap();
    let clock = i64::try_from(anchor()).unwrap() - i64::try_from(now()).unwrap();
    let open = |(at, relay)| {
        opened(&format!("early-{at}"), &CHAIN[..=from], |_| true, |node| starts(node, Some(relay), clock))
    };
    let last = keys::Identity::new([25; 32]);
    let nodes: Vec<_> = relays().into_iter().chain([last]).enumerate().map(open).collect();
    let has = |node: &Test| {
        node.makes();
        node.links.words()
    };
    until(|| nodes[..4].iter().all(|node| has(node) == [(UNTIL, true)]));
    assert_eq!(has(&nodes[4]).len(), 0, "it has no bond yet");

    let mut state = lock(&nodes[0].forks).state().clone();
    let bond = |relay: usize| CHAIN[usize::try_from(FUNDED).unwrap()].txs[relay].id();
    let coin = |relay: usize| (CHAIN[from].txs[relay].id(), money::COIN - 2 * tx::STEP);
    let mut txs = vec![
        changes(&state, coin(0), tx::Bond::Rename(bond(0), word(&nodes[0].identity, UNTIL + 1))),
        changes(&state, coin(1), tx::Bond::Revoke(bond(1))),
        bonds(&state, 30, &nodes[4].identity),
    ];
    let mut comes = |height: u64| {
        let b = next(&state, std::mem::take(&mut txs), dated(height));
        state.apply(&b, &[0; 32], now(), |_| true, &state::Machine::here()).unwrap();
        for node in &nodes {
            lock(&node.forks).add(&b, |_, _| [0; 32], node.now(), |_| true).unwrap();
        }
    };
    comes(money::LINKS_FROM + 1);
    let words =
        [Some(UNTIL + 1), None, Some(UNTIL), Some(UNTIL), Some(UNTIL)].map(|word| word.map(|word| (word, true)));
    until(|| nodes.iter().zip(&words).all(|(node, word)| has(node) == word.as_slice()));
    (money::LINKS_FROM + 2..RELAYS_FROM).for_each(comes);
    for (node, word) in nodes.iter().zip(&words) {
        assert_eq!(has(node), word.as_slice(), "none is hashed anew");
    }
    // Each place's link is there at the relay it is drawn for, by the word the course has.
    let forks = lock(&nodes[0].forks);
    let course = forks.state().course().unwrap();
    let shows = |node: &Test, place: u64| {
        let me = keys::node_name(node.identity.key());
        let (word, down) = (course.until(&me, place)?, course.down(&me, place)?);
        node.links.link(&me, word, down).filter(|link| course.fits(place, link))
    };
    for place in 0..turns::EPOCH {
        assert_eq!(nodes.iter().filter_map(|node| shows(node, place)).count(), 1, "{place}");
    }
}

#[test]
fn a_relay_whose_links_are_not_hashed_yet_as_its_place_opens_shows_its_link_once_they_are() {
    let nodes = begun("hashed", 0);
    for node in &nodes {
        decides(node, &CHAIN[CHAIN.len() - 1].header.id());
        node.set.store(anchor() + PLACE, Relaxed);
    }
    let by = drawn(&nodes[0]).1.unwrap();
    let own = nodes.iter().find(|node| keys::node_name(node.identity.key()) == by).unwrap();
    // The place is only just open at each look: without its link it never has a block, for that takes a turn.
    until(|| {
        own.makes();
        lock(&own.making).waited(Duration::ZERO);
        let forks = lock(&own.forks);
        lock(&own.making).proposal(&forks, own.now(), 0).is_some()
    });
}

/// The final blocks of `node` that settled a place of the draw, each one, the first place's first.
fn settled(node: &Test) -> Vec<Block> {
    let (forks, mut place) = (lock(&node.forks), 0);
    let last = forks.last().map_or(0, |last| last.at.0);
    let ids = (RELAYS_FROM..=last).filter_map(|number| forks.at(usize::try_from(number).unwrap()));
    let settles = |b: &Block| {
        let open = b.header.difficulty == 0 && b.header.time >= anchor() + (place + 1) * PLACE;
        place += u64::from(open);
        open
    };
    ids.map(|id| forks.light(&id).unwrap()).filter(settles).collect()
}

/// The first blocks of the relays with no relay's chain of links hashed as the first place opens, nor as the next one
/// does. Each place passes without its link once a turn is over, in a block that becomes final, and once the chains are
/// there places are settled by their links. No node is started anew.
#[test]
fn places_pass_without_links_until_the_relays_have_hashed_their_chains_and_are_settled_by_them_after() {
    let mut nodes = begun("unhashed", 0);
    // The clocks begin as they run: to open them all takes as long as some places.
    let clock = i64::try_from(anchor()).unwrap() - i64::try_from(now()).unwrap();
    for node in &mut nodes {
        Arc::get_mut(node).unwrap().clock = clock;
    }
    let four = &nodes[..4];
    let held = |back| four.iter().for_each(|node| node.links.holds(UNTIL, back));
    held(true);
    run(four);
    until(|| at_least(four, RELAYS_FROM - 2));
    mines(&nodes[3], 1);
    within(4, || four.iter().all(|node| settled(node).len() >= 2));
    held(false);
    // The places due by now passed without one, or the last of them still may.
    let due = usize::try_from((nodes[0].now() - anchor()) / PLACE).unwrap();
    within(4, || four.iter().all(|node| settled(node).iter().skip(due).any(|b| b.link.is_some())));
    let blocks = settled(&nodes[0]);
    let after: Vec<_> =
        (1..).zip(&blocks).map(|(n, b)| (b.header.time - anchor() - n * PLACE, b.link.is_some())).collect();
    println!("{due} places due as the hashing began; seconds after each opened, and whether by its link: {after:?}");
    assert!(blocks[..2].iter().all(|b| b.link.is_none()));
    assert!(after.iter().all(|(seconds, linked)| *linked || *seconds >= TURN), "before its turn was over: {after:?}");
}

/// The last link inside the bound and the first outside it, from a peer: until then no relay shows any.
#[test]
fn a_peer_s_link_is_taken_as_far_below_the_last_one_as_the_bound_and_one_further_shuts_it_out() {
    let node = alone("far", 1);
    let settles = |until: u64| {
        while drawn(&node).0 < until {
            node.set.store(anchor() + (drawn(&node).0 + 1) * PLACE, Relaxed);
            let id = proposes(&node, makes(&node, &[], None));
            decides(&node, &id);
        }
        drawn(&node)
    };
    let link = |by: [u8; 32], down: u64| {
        let relay = relays().into_iter().find(|relay| keys::node_name(relay.key()) == by).unwrap();
        *turns::link(&by, &relay.links(UNTIL), down)
    };
    let sends = |at: &str, place: u64, link: Link| says_at(at, &node, Message::Place(place, Box::new(link)));
    let (good, bad) = ("127.0.0.3:9", "127.0.0.2:9");
    let (place, by) = settles(SILENT - 1);
    assert!(sends(bad, place, [7; 64]).is_err(), "it is looked at");
    assert!(sends(good, place, link(by.unwrap(), SILENT)).is_ok());
    assert_eq!(blamed(&node, good), 0);
    let (place, by) = settles(SILENT);
    assert!(sends(good, place, link(by.unwrap(), SILENT + 1)).is_err());
    assert_eq!(blamed(&node, good), FORGED);
}

#[test]
fn a_vote_before_any_block_could_be_there_leaves_the_count_of_lost_time_as_it_was() {
    let nodes = begun("early-vote", 0);
    let three = &nodes[..3];
    // The stamps first: one takes about as long as a turn does here, and the votes would come later by as much.
    let txs = (20..44).map(|with| pays(&nodes[0], with));
    let stamped: Vec<_> = txs.map(|tx| thread::spawn(move || (mempool::stamp(&tx), tx))).collect();
    let stamped: Vec<_> = stamped.into_iter().map(|made| made.join().unwrap()).collect();
    run(three);
    until(|| at_least(three, RELAYS_FROM - 2));
    mines(&nodes[2], 1);
    // The fourth relay votes for none as soon as each block is final. Alone it does not have the rounds begin before
    // the next turn.
    let first = lock(&nodes[0].forks).last().unwrap().at.0;
    let decided = |number| {
        until(|| at_least(three, number) && three.iter().all(|node| lock(&node.votes).after().0 >= number));
    };
    let rounds = || -> Vec<u32> {
        let (forks, votes) = (lock(&nodes[0].forks), lock(&nodes[0].votes));
        let numbers = first + 1..=forks.last().unwrap().at.0;
        let ids = numbers.map(|number| forks.at(usize::try_from(number).unwrap()).unwrap());
        ids.map(|id| votes.proof_of(&id).unwrap().round).collect()
    };
    decided(first);
    for (number, (nonce, tx)) in (first + 1..).zip(stamped) {
        let mut before = vec![];
        for node in three {
            // Not by `told`: another node may have passed it on by now, and a final block may hold it. What spends its
            // notes is this very payment then, told to a node before.
            match node.told_all(Tx::decode(&tx.encode()).unwrap(), nonce, "127.0.0.1:9".parse().unwrap()) {
                Ok(()) => {}
                Err(Clash | Invalid(Reject::Spent)) => {
                    let by = spender(node, &tx);
                    assert!(by.is_some_and(|by| before.contains(&by)), "spent by another payment: {by:?}");
                }
                Err(why) => panic!("refused for another reason: {why:?}"),
            }
            before.push(tx.id());
            hears(node, 3, Said::First(None, None));
        }
        decided(number);
        // Six blocks at least, and more until the fourth had the first turn in one.
        if number >= first + 6 && rounds().contains(&1) {
            break;
        }
    }
    let rounds = rounds();
    println!("rounds {rounds:?}");
    assert!(rounds.contains(&0), "where another has the first turn no round went by: {rounds:?}");
    // Where the fourth has it one does, which is not counted.
    assert!(rounds.contains(&1), "nothing is shown, for it never had it: {rounds:?}");
    let (forks, votes) = (lock(&nodes[0].forks), lock(&nodes[0].votes));
    let slow = crate::made::lately(&forks, |id| Some(votes.proof_of(id)?.round));
    let twice = u32::try_from(rounds.iter().filter(|round| **round == 2).count()).unwrap();
    assert_eq!(slow, twice * Duration::from_millis(1_200), "{rounds:?}");
}

#[test]
fn each_relay_has_a_block_to_propose_in_every_turn_though_nobody_pays_or_mines_and_waits_for_a_places_link() {
    let nodes = begun("due", 0);
    let has = |node: &Arc<Test>| {
        node.makes();
        let forks = lock(&node.forks);
        lock(&node.making).proposal(&forks, node.now(), 0)
    };
    let mut last = CHAIN[CHAIN.len() - 1].header.id();
    for place in 1..=2 {
        for node in &nodes {
            decides(node, &last);
            // Too early for the block to be one of the turn the place opens in.
            node.set.store(anchor() + place * PLACE - 3, Relaxed);
            assert_eq!(has(node).is_some(), node.relay.is_some(), "no place is open, and nobody pays");
            node.set.store(anchor() + place * PLACE, Relaxed);
        }
        let by = drawn(&nodes[0]).1.unwrap();
        let (theirs, others): (Vec<_>, Vec<_>) =
            nodes[..4].iter().partition(|node| keys::node_name(node.identity.key()) == by);
        // Its chain is hashed since the first look above. For it the place is only just open at each look, so what has
        // it make a block is its own link and no wait.
        until(|| {
            let made = has(theirs[0]).is_some();
            lock(&theirs[0].making).waited(Duration::ZERO);
            made
        });
        let start = Instant::now();
        let early = others.iter().any(|node| has(node).is_some());
        assert!(!early || start.elapsed() >= Duration::from_secs(TURN), "its link may still come");
        until(|| others.iter().all(|node| has(node).is_some()));
        assert!(start.elapsed() >= Duration::from_secs(TURN), "and none is made without it earlier");
        assert_eq!(has(&nodes[4]), None, "it is no relay");
        // Nothing becomes final for long: each has one for the turn that runs.
        for node in &nodes[..4] {
            node.set.store(anchor() + place * PLACE + 100 * TURN, Relaxed);
            assert!(has(node).is_some());
            node.set.store(anchor() + place * PLACE, Relaxed);
        }
        let b = makes(&nodes[0], &[], None);
        assert_eq!(b.header.last, CHAIN[CHAIN.len() - 1].header.id(), "the last mined one still");
        last = b.header.id();
        for node in &nodes {
            proposes(node, copy(&b));
        }
    }
}

/// Has `node` hear what `relay` says in the first round.
fn hears(node: &Test, relay: usize, said: Said) {
    hears_in(node, relay, 0, said);
}

fn hears_in(node: &Test, relay: usize, round: u32, said: Said) {
    let (vote, mut peer) = (Box::new(votes(node, &relays()[relay], round, said)), Peer::new(&lock(&node.forks)).0);
    node.final_said("127.0.0.1:9".parse().unwrap(), &mut peer, Message::Vote(vote)).unwrap();
}

/// Has `node` hear `relay` propose `count` blocks nobody has, each in one of the rounds `of` gives.
fn makes_up(node: &Test, relay: usize, count: u8, of: impl Fn(u32) -> u32) {
    for n in 0..count {
        hears_in(node, relay, of(n.into()), Said::Proposal([n + 1; 64], None));
    }
}

/// Whether `node` has the header of the block `id`.
fn has(node: &Test, id: &hash::Digest) -> bool {
    lock(&node.forks).header(id).is_some()
}

/// Has `node` hear three relays give the block `id` their second votes, which make it final.
fn finishes(node: &Test, order: &[usize], id: hash::Digest) {
    order[..3].iter().for_each(|relay| hears(node, *relay, Said::Second(Some(id))));
}

/// A node that is no relay in the relays' first decision, and who votes in it.
fn watches(name: &str) -> (Arc<Test>, Vec<usize>) {
    let node = begun(name, 2).pop().unwrap();
    let order = stands(&node);
    (node, order)
}

fn copy(b: &Block) -> Block {
    Block::decode(&b.encode()).unwrap()
}

/// What `node` answers to a call for exchanges.
fn calls(node: &Test, method: &str, params: &str) -> ::rpc::Json {
    let params = ::rpc::parse(params).unwrap();
    ::rpc::parse(&crate::rpc::called(node, Some(method), &params).unwrap()).unwrap()
}

/// Two blocks of one step have a number each, which the calls for exchanges go by: the last one's names it, and it has
/// one confirmation.
#[test]
fn the_calls_count_two_blocks_of_one_step_as_two() {
    let node = alone("rpc-count", 1);
    let call = |method: &str, params: &str| calls(&node, method, params);
    let count = || call("getblockcount", "[]").number();
    assert_eq!(count(), Some(RELAYS_FROM - 1), "the anchor's");
    let made = [1, 2].map(|with| {
        node.set.store(anchor() + u64::from(with) * TURN, Relaxed);
        let id = proposes(&node, makes(&node, &[&pays(&node, with)], None));
        decides(&node, &id);
        id
    });
    let steps = made.map(|id| lock(&node.forks).light(&id).unwrap().header.height);
    assert_eq!(steps[0], steps[1]);
    assert_eq!(count(), Some(RELAYS_FROM + 1));
    for (id, number, deep) in [(&made[0], RELAYS_FROM, 2), (&made[1], RELAYS_FROM + 1, 1)] {
        assert_eq!(call("getblockhash", &format!("[{number}]")).text(), Some(&*crate::hex(id)));
        let block = call("getblock", &format!(r#"["{}"]"#, crate::hex(id)));
        assert_eq!((block.get("height").number(), block.get("confirmations").number()), (Some(number), Some(deep)));
    }
}

/// A step may have many blocks, and it is the step that says how long a vote after one of them is punished.
#[test]
fn a_wrong_vote_is_kept_for_as_many_steps_as_it_is_punished_however_many_blocks_they_have() {
    use crate::votes::Chain;
    let node = alone("punished", 1);
    let grows = |with: u8| {
        let id = proposes(&node, makes(&node, &[&pays(&node, with)], None));
        decides(&node, &id);
    };
    for with in [1, 2] {
        node.set.store(anchor() + u64::from(with) * TURN, Relaxed);
        grows(with);
    }
    let punished = |step: u64| {
        let forks = lock(&node.forks);
        let (state, last) = (forks.state(), forks.last().unwrap().at.0);
        assert_eq!((state.height(), last), (step, state.blocks() - 1));
        (RELAYS_FROM..=last + 1).map(|number| node.here(&forks).punished(number)).collect::<Vec<_>>()
    };
    let step = RELAYS_FROM - 1;
    assert_eq!(punished(step), [true; 3], "two blocks of one step, and one to come");
    let hold = coinbase::bonds::hold(step);
    at_step(&node, step + hold);
    mines(&node, 1);
    let mined = lock(&node.forks).state().tip();
    decides(&node, &mined);
    assert_eq!(punished(step + hold), [true; 4]);
    at_step(&node, step + hold + 1);
    grows(3);
    assert_eq!(punished(step + hold + 1), [false, false, true, true, true]);
}

/// A node and a wallet let go of the numbers of older steps alike.
#[test]
fn a_wrong_vote_is_in_a_block_of_the_last_step_it_is_punished_in_and_a_wallet_takes_that_block() {
    use coinbase::wrong::{Proof, Votes, voted};
    let (node, mut view, hold) = (alone("punished-last", 1), payee(None), coinbase::bonds::hold(RELAYS_FROM));
    let twice = |relay: usize, after: (u64, hash::Digest)| {
        let relay = &relays()[relay];
        let said = [1, 2].map(|block| {
            let message = finality::Message { round: 0, said: Said::First(Some([block; 64]), None) };
            (message, Box::new(relay.vote(&voted(&after, message), [5; 32])))
        });
        Wrong { key: Box::new(*relay.key()), proof: Proof::Votes(Votes { after, said }) }
    };
    // The next final block, some seconds into a step, which the wallet reads: its number and ID, and how many it
    // proves.
    let mut last = (RELAYS_FROM - 1, CHAIN[CHAIN.len() - 1].header.id());
    let mut grows = |step: u64, since: u64, wrongs: &[Wrong]| {
        node.set.store(anchor() + (step + 1 - RELAYS_FROM) * chain::TARGET + since, Relaxed);
        let b = proves(&node, &[], None, wrongs);
        assert_eq!(b.header.height, step);
        let (count, id) = (b.wrongs.len(), proposes(&node, b));
        decides(&node, &id);
        let newest = proof(last, id, &relays()[..3]);
        assert!(follows(plays(&node, gives(Some(newest))), &mut view, None, node.now()).0.unwrap());
        assert_eq!(view.end.id, id, "of the step {step}");
        last = (last.0 + 1, id);
        (last, count)
    };
    let [(first, _), (second, _)] = [0, 1].map(|after| grows(RELAYS_FROM + after, 0, &[]));
    // A wallet that was away for longer goes by a release.
    grows(RELAYS_FROM + hold / 2, 0, &[]);
    assert_eq!(grows(RELAYS_FROM + hold, 0, &[twice(2, first)]).1, 1);
    let (over, step) = ([twice(1, first), twice(3, second)], RELAYS_FROM + hold + 1);
    assert_eq!(grows(step, 0, &over[..1]).1, 0);
    lock(&node.wrongs).extend(over.clone());
    assert_eq!(node.carries(lock(&node.forks).state(), step, node.now()).1, over[1..]);
    assert!(*lock(&node.wrongs) == over[1..], "the other waits no more");
    assert_eq!(grows(step, TURN, &over).1, 1);
}

/// The number a wallet has for a payment's block, which its calls for exchanges tell, is the node's: the node names by
/// it the block that has the payment, and both count it as deep. Two of the blocks are of one step, and the next step
/// has none.
#[test]
fn a_wallet_and_the_node_count_the_block_of_a_payment_alike() {
    let node = alone("rpc-both", 1);
    let made = [1, 2, 2 * chain::TARGET + 1].map(|since| {
        node.set.store(anchor() + since, Relaxed);
        let tx = gives_coin(&node, 20 + u8::try_from(since).unwrap());
        let id = proposes(&node, makes(&node, &[&tx], None));
        decides(&node, &id);
        (tx.id(), id)
    });
    let mut view = payee(None);
    view.t_addrs = vec![keys::t_address(&PAYER)];
    let newest = proof((RELAYS_FROM + 1, made[1].1), made[2].1, &relays()[..3]);
    assert!(follows(plays(&node, gives(Some(newest))), &mut view, None, node.now()).0.unwrap());
    let steps: Vec<u64> = view.moves.iter().map(|coin| coin.height).collect();
    assert_eq!(steps, [RELAYS_FROM - 1, RELAYS_FROM - 1, RELAYS_FROM + 1]);
    for (coin, (tx, id)) in view.moves.iter().zip(made) {
        let number = view.number_of(coin);
        assert_eq!(calls(&node, "getblockhash", &format!("[{number}]")).text(), Some(&*crate::hex(&id)));
        let block = calls(&node, "getblock", &format!(r#"["{}"]"#, crate::hex(&id)));
        assert_eq!(block.get("tx"), &::rpc::Json::List(vec![::rpc::Json::Text(crate::hex(&tx))]));
        assert_eq!(block.get("confirmations").number(), Some(view.depth(number)));
    }
}

#[test]
fn a_relay_that_proposes_a_block_for_each_of_many_rounds_keeps_no_other_relay_s_out() {
    // In the rounds to come in which it has the turn, and in all the others.
    for (name, own) in [("ahead", true), ("astray", false)] {
        let (node, order) = watches(name);
        makes_up(&node, order[1], 65, |n| if own { 4 * n + 1 } else { n + n.div_ceil(3) });
        let b = makes(&node, &[&pays(&node, 1)], None);
        let id = b.header.id();
        hears(&node, order[0], Said::Proposal(id, None));
        brings(&node, b);
        assert!(has(&node, &id), "{name}");
        finishes(&node, &order, id);
        assert_eq!(last(&node), Some(RELAYS_FROM), "{name}");
    }
}

#[test]
fn a_block_that_is_final_comes_in_whatever_the_relays_have_proposed_besides() {
    let (node, order) = watches("besides");
    for (at, relay) in (0..).zip(&order) {
        makes_up(&node, *relay, 20, |n| 4 * n + at);
    }
    let b = makes(&node, &[&pays(&node, 1)], None);
    finishes(&node, &order, b.header.id());
    node.makes();
    brings(&node, b);
    assert_eq!(last(&node), Some(RELAYS_FROM));
}

#[test]
fn of_two_blocks_proposed_in_one_round_the_first_is_taken_and_the_other_once_it_is_final_or_proposed_again() {
    for again in [false, true] {
        let (node, order) = watches(&format!("two-{again}"));
        let [first, other] = [1, 2].map(|with| makes(&node, &[&pays(&node, with)], None));
        let id = other.header.id();
        for b in [&first, &other] {
            hears(&node, order[0], Said::Proposal(b.header.id(), None));
            brings(&node, copy(b));
        }
        assert!(has(&node, &first.header.id()) && !has(&node, &id));
        if again {
            hears_in(&node, order[1], 1, Said::Proposal(id, None));
        } else {
            finishes(&node, &order, id);
            node.makes();
        }
        brings(&node, other);
        assert!(has(&node, &id));
        assert_eq!(last(&node), (!again).then_some(RELAYS_FROM));
    }
}

#[test]
fn a_block_proposed_for_a_round_to_come_is_not_taken_before_the_votes_are_there() {
    let (node, order) = watches("early");
    let b = makes(&node, &[&pays(&node, 1)], None);
    let id = b.header.id();
    hears_in(&node, order[1], 5, Said::Proposal(id, None));
    node.makes();
    brings(&node, copy(&b));
    assert!(!has(&node, &id));
    // Two of four are in the round before it.
    for relay in &order[2..] {
        hears_in(&node, *relay, 4, Said::First(None, None));
    }
    brings(&node, b);
    assert!(has(&node, &id));
}

/// The relays' blocks that the peer on `line` is asked for.
fn asked(line: &crate::Link) -> Vec<hash::Digest> {
    let of = |bytes: &Vec<u8>| if let Message::GetMade(id) = Message::decode(bytes)? { Some(id) } else { None };
    lock(&line.waiting).messages.iter().filter_map(of).collect()
}

/// A node that is still in round 0 is sent what a relay proposed in three of its rounds, and has a place for two. The
/// last is taken once the votes are there. If its block never comes, that round has none and the next has its own.
#[test]
fn a_node_that_comes_late_takes_the_block_of_the_round_that_runs_or_else_that_of_the_next() {
    for comes in [true, false] {
        let (node, order) = watches(&format!("late-{comes}"));
        let [b, other] = [1, 2].map(|with| makes(&node, &[&pays(&node, with)], None));
        let [id, next] = [&b, &other].map(|b| b.header.id());
        let line = unread(&node);
        for (round, id) in [(0, [1; 64]), (4, [2; 64]), (8, id), (8, [3; 64])] {
            hears_in(&node, order[0], round, Said::Proposal(id, None));
        }
        assert!(lock(&node.votes).decision().is_none(), "one relay of four is no reason to begin it");
        let there = |round| order[2..].iter().for_each(|by| hears_in(&node, *by, round, Said::First(None, None)));
        there(8);
        // It was heard once, so again it is no news.
        hears_in(&node, order[0], 8, Said::Proposal(id, None));
        thread::sleep(Duration::from_millis(250));
        node.makes();
        let asked = asked(&line);
        assert!(asked.contains(&id) && !asked.contains(&[3; 64]), "of two in that round it is the first");
        if comes {
            brings(&node, b);
        }
        assert_eq!(has(&node, &id), comes);
        there(9);
        hears_in(&node, order[1], 9, Said::Proposal(next, None));
        brings(&node, other);
        order[..3].iter().for_each(|by| hears_in(&node, *by, 9, Said::Second(Some(next))));
        assert_eq!(last(&node), Some(RELAYS_FROM));
        assert!(has(&node, &next));
    }
}

/// Whichever peer is next in turn.
#[test]
fn a_block_is_asked_first_of_the_peer_that_brought_its_proposal() {
    let (node, order) = watches("first");
    node.votes_with("127.0.0.2:9".parse().unwrap());
    let (line, id) = (unread(&node), [1; 64]);
    hears(&node, order[0], Said::Proposal(id, None));
    thread::sleep(Duration::from_millis(250));
    node.makes();
    assert_eq!(asked(&line), [id]);
}

/// A relay that has just started hears the same three proposals while it only listens.
#[test]
fn a_relay_that_only_listened_takes_the_block_of_the_round_that_runs_once_it_decides() {
    let nodes = begun("listens", 2);
    let order = nodes[..4].iter().map(|node| stands(node)).collect::<Vec<_>>().swap_remove(0);
    let (votes, clock) = (files("listens", order[1]), nodes[order[1]].clock);
    drop(nodes);
    let node = again("listens", order[1], clock, &votes);
    let b = makes(&node, &[&pays(&node, 1)], None);
    let id = b.header.id();
    for (round, id) in [(0, [1; 64]), (4, [2; 64]), (8, id)] {
        hears_in(&node, order[0], round, Said::Proposal(id, None));
    }
    order[2..].iter().for_each(|by| hears_in(&node, *by, 8, Said::First(None, None)));
    assert!(lock(&node.votes).decision().is_none(), "it only listens");
    listened(&node);
    brings(&node, b);
    assert!(has(&node, &id));
}

#[test]
fn a_block_comes_from_who_has_it_though_another_peer_sends_its_first_part_all_the_time_and_no_more() {
    let nodes = begun("silent", 2);
    let order = nodes[..4].iter().map(|node| stands(node)).collect::<Vec<_>>().swap_remove(0);
    let two = [nodes[order[1]].clone(), nodes[4].clone()];
    let [has_it, node] = &two;
    stands(node);
    let b = makes(has_it, &[&pays(has_it, 1)], None);
    let id = b.header.id();
    run(&two);
    until(|| two.iter().all(|node| lock(&node.voting).len() == 1));
    let ends = std::sync::atomic::AtomicBool::new(false);
    thread::scope(|scope| {
        hears(node, order[0], Said::Proposal(id, None));
        let sends = || {
            while !ends.load(Relaxed) {
                says(node, Message::Made(Box::new(Made::of(copy(&b))))).unwrap();
                thread::sleep(Duration::from_millis(1));
            }
        };
        scope.spawn(sends);
        thread::sleep(Duration::from_millis(100));
        hears(has_it, order[0], Said::Proposal(id, None));
        brings(has_it, copy(&b));
        listened(has_it);
        let start = Instant::now();
        while !has(node, &id) && start.elapsed() < Duration::from_secs(6) {
            thread::sleep(Duration::from_millis(10));
        }
        ends.store(true, Relaxed);
    });
    assert!(has(has_it, &id) && has(node, &id));
}

/// Gives `node` what waits on the `line` of another node, as its one peer says it.
fn carries(line: &crate::Link, node: &Test) {
    let said = std::mem::take(&mut lock(&line.waiting).messages);
    for message in said.iter().filter_map(|bytes| Message::decode(bytes)) {
        if matches!(message, Message::Vote(_)) {
            let mut peer = Peer::new(&lock(&node.forks)).0;
            node.final_said("127.0.0.1:9".parse().unwrap(), &mut peer, message).unwrap();
        } else {
            says(node, message).unwrap();
        }
    }
}

/// Once its round is over a relay's proposal goes out again, and alone: a peer that had neither it nor its block asks
/// for that.
#[test]
fn a_proposal_handed_on_again_has_a_peer_that_lacks_its_block_ask_for_it() {
    let nodes = begun("handed", 2);
    let order = nodes.iter().map(|node| stands(node)).collect::<Vec<_>>().swap_remove(0);
    let (relay, other) = (&nodes[order[0]], &nodes[4]);
    let [from, to] = [relay, other].map(|node| unread(node));
    let id = kept(relay, 1);
    until(|| {
        relay.decided();
        shown(&from).len() == 2
    });
    assert_eq!(shown(&from), [(id, false), (id, true)]);
    // None of that comes to the other, and the round ends with no block.
    lock(&from.waiting).messages.clear();
    for said in [Said::First(None, None), Said::Second(None)] {
        order[1..3].iter().for_each(|voter| hears(relay, *voter, said));
    }
    until(|| {
        relay.decided();
        !shown(&from).is_empty()
    });
    assert_eq!(shown(&from), [(id, false)]);
    assert!(!has(other, &id));
    until(|| {
        carries(&from, other);
        other.makes();
        carries(&to, relay);
        has(other, &id)
    });
}

/// What `node` itself has said in the decision that it is at, each with its round.
fn own(node: &Test) -> Vec<(u32, Said)> {
    let me = keys::node_name(node.identity.key());
    let own = lock(&node.votes).rests().into_iter().filter(|vote| vote.relay == me);
    own.map(|vote| (vote.message.round, vote.message.said)).collect()
}

/// Has `node` come to the relays' first decision, its clock standing two seconds past the anchor. Returns who votes in
/// it, the one that proposes in the first round first.
fn stands(node: &Test) -> Vec<usize> {
    node.set.store(anchor() + 2, Relaxed);
    knows(node);
    decides(node, &CHAIN[CHAIN.len() - 1].header.id());
    order(node)
}

/// The same with the proof that the anchor is final.
fn stands_proven(node: &Test) -> Vec<usize> {
    proven(node);
    stands(node)
}

/// Makes the anchor final at `node` with its proof, so that a block mined next names it: one that names none carries
/// payments at once.
fn proven(node: &Test) {
    let [before, anchor] = [2, 1].map(|back| CHAIN[CHAIN.len() - back].header.id());
    let proof = proof((RELAYS_FROM - 2, before), anchor, &relays()[..3]).encode();
    let marked = lock(&node.forks).finish(&anchor, &proof, finals::BACK, node.now(), |_| true);
    assert!(matches!(marked, Ok(forks::Finished::Final(_))));
}

/// Who votes in the decision that `node` is at, the one that proposes in the first round first.
fn order(node: &Test) -> Vec<usize> {
    let place = |name| relays().iter().position(|relay| keys::node_name(relay.key()) == name).unwrap();
    lock(&node.forks).last().unwrap().voters.iter().map(|(name, _)| place(*name)).collect()
}

/// Waits until `node`, which has a reason to, has begun its decision: a relay that has just started listens for a round
/// before that.
fn listened(node: &Test) {
    until(|| {
        node.decided();
        lock(&node.votes).decision().is_some()
    });
}

/// Has `node`, which votes at the place `at` of `order`, give the block `b` both its votes: signed at once, since those
/// of the one that proposes and of another came before the block, and the proposal too, while it only listened.
fn gives_both(node: &Test, order: &[usize], at: usize, b: &Block) {
    let id = b.header.id();
    let (first, second) = (Said::First(Some(id), None), Said::Second(Some(id)));
    for (relay, said) in [(order[0], first), (order[at % 3 + 1], first), (order[0], Said::Proposal(id, None))] {
        hears(node, relay, said);
    }
    listened(node);
    brings(node, Block::decode(&b.encode()).unwrap());
    assert_eq!(own(node), [(0, first), (0, second)]);
}

/// What the peer at `at` is blamed for by `node`.
fn blamed(node: &Test, at: &str) -> u64 {
    let ip = at.parse::<SocketAddr>().unwrap().ip();
    lock(&node.blamed).iter().find(|(of, ..)| *of == ip).map_or(0, |(_, points, _)| *points)
}

/// Who spends in the open here.
static PAYER: LazyLock<keys::Spend> = LazyLock::new(|| keys::transparent(&[5; 32], 0));

/// A payment that pays a coin to [`PAYER`] too.
fn gives_coin(node: &Test, with: u8) -> Tx {
    let t_outputs = vec![tx::TOutput { value: money::COIN, t_addr: keys::t_address(&PAYER) }];
    Tx { t_outputs, ..pays(node, with) }
}

/// Spends the coin of `coin` in the open, to `count` outputs. If `until` is given it calls a contract, in that block or
/// one before it alone.
fn spends(node: &Test, coin: &Tx, count: usize, until: Option<u64>) -> Tx {
    let back = keys::t_address(&PAYER);
    let full = until.map(|until| tx::Full {
        to: tx::To::New(b"a program".to_vec()),
        words: vec![],
        coins: 0,
        lays: 0,
        gives: vec![],
        back,
        least: (0, vec![]),
        until,
        most: 1_000_000,
        names: tx::full::Names::new(),
    });
    let (nullifiers, outputs, proof) = (vec![], vec![], vec![]);
    let t_outputs = (0..count).map(|_| tx::TOutput { value: tx::LEAST, t_addr: back }).collect();
    let mut tx =
        Tx { nullifiers, outputs, proof, t_inputs: vec![input(&PAYER, coin.id())], t_outputs, full, ..payment(node) };
    tx.fee = tx.floor();
    tx.t_outputs[0].value = money::COIN - tx.fee - (count as u64 - 1) * tx::LEAST;
    tx.t_inputs[0].signature = keys::t_sign(&PAYER, &tx.id(), [4; 32]).into();
    tx
}

/// Has a peer give the payments of a block, one in the open and one shielded, as `change` leaves them. It is blamed for
/// them, none of the block is taken, and it comes whole from another peer and is final.
fn answers_falsely(name: &str, change: impl Fn(&mut [Tx; 2])) {
    let (node, _) = watches(name);
    let (first, second, coin) = ("127.0.0.1:9", "127.0.0.2:9", gives_coin(&node, 1));
    let before = proposes(&node, makes(&node, &[&coin], None));
    decides(&node, &before);
    node.set.store(anchor() + 3, Relaxed);
    let b = makes(&node, &[&spends(&node, &coin, 1, None), &pays(&node, 2)], None);
    let (id, order) = (b.header.id(), order(&node));
    let whole = || -> [Tx; 2] { copy(&b).txs.try_into().unwrap_or_else(|_| panic!("two")) };
    let mut given = whole();
    change(&mut given);

    hears(&node, order[0], Said::Proposal(id, None));
    says_at(first, &node, Message::Made(Box::new(Made::of(copy(&b))))).unwrap();
    let had = blamed(&node, first);
    let refused = says_at(first, &node, Message::Payments(id, given.into()));
    assert!(refused.is_err() && !has(&node, &id), "refused: {refused:?}");
    assert_eq!(blamed(&node, first), had + BROKEN);
    says_at(second, &node, Message::Made(Box::new(Made::of(copy(&b))))).unwrap();
    until(|| {
        node.makes();
        says_at(second, &node, Message::Payments(id, whole().into())).unwrap();
        has(&node, &id)
    });
    finishes(&node, &order, id);
    assert_eq!((last(&node), blamed(&node, second)), (Some(RELAYS_FROM + 1), 0));
}

#[test]
fn a_payment_given_without_its_proof_is_its_senders_fault_and_the_block_comes_from_another() {
    answers_falsely("unproven", |txs| txs[1] = Tx::decode(&txs[1].light()).unwrap());
}

#[test]
fn a_payment_given_without_its_signatures_is_its_senders_fault_and_the_block_comes_from_another() {
    answers_falsely("unsigned", |txs| {
        let bytes = txs[0].unsigned();
        let unsigned = || Tx::decode_unsigned(&bytes).unwrap();
        // It is no form that a message is read in.
        assert!(Tx::decode(&bytes).is_none());
        assert!(Message::decode(&Message::Payments([0; 64], vec![unsigned()]).encode()).is_none());
        txs[0] = unsigned();
    });
}

#[test]
fn a_payment_given_with_another_proof_is_its_senders_fault_and_the_block_comes_from_another() {
    answers_falsely("reproven", |txs| txs[1].proof[0] ^= 1);
}

#[test]
fn a_block_s_first_part_with_another_proof_is_refused_and_false_ids_cost_the_asking_alone() {
    let (node, order) = watches("hints");
    let txs = [1, 2].map(|with| pays(&node, with));
    let b = makes(&node, &[&txs[0], &txs[1]], None);
    let id = b.header.id();
    hears(&node, order[0], Said::Proposal(id, None));
    let false_one = || {
        let mut b = copy(&b);
        b.txs[1].proof[0] ^= 1;
        Message::Made(Box::new(Made::of(b)))
    };
    let had = blamed(&node, "127.0.0.1:9");
    assert!(says(&node, false_one()).is_err());
    assert_eq!(blamed(&node, "127.0.0.1:9"), had + BROKEN);
    // Both wait here, and each is named by the other's ID.
    for tx in &txs {
        told(&node, tx);
    }
    let mut made = Made::of(copy(&b));
    (made.txs[0].0, made.txs[1].0) = (made.txs[1].0, made.txs[0].0);
    says(&node, Message::Made(Box::new(made))).unwrap();
    assert!(!has(&node, &id));
    assert!(says_at("127.0.0.2:9", &node, false_one()).is_err(), "nor does it show that a peer has the block");
    says(&node, Message::Payments(id, copy(&b).txs)).unwrap();
    assert!(has(&node, &id));
}

#[test]
fn a_peer_that_does_not_answer_for_a_block_is_passed_over_and_blamed() {
    let (node, order) = watches("mute");
    let (mute, other) = ("127.0.0.1:9", "127.0.0.2:9");
    for at in [mute, other] {
        node.votes_with(at.parse().unwrap());
    }
    let b = makes(&node, &[&pays(&node, 1)], None);
    let id = b.header.id();
    hears(&node, order[0], Said::Proposal(id, None));
    for at in [mute, other] {
        says_at(at, &node, Message::Made(Box::new(Made::of(copy(&b))))).unwrap();
    }
    let start = Instant::now();
    until(|| {
        node.makes();
        says_at(other, &node, Message::Payments(id, copy(&b).txs)).unwrap();
        has(&node, &id)
    });
    assert!(start.elapsed() < Duration::from_secs(2), "before the first is at fault: {:?}", start.elapsed());
    assert_eq!(blamed(&node, mute), 0);
    until(|| {
        node.makes();
        blamed(&node, mute) > 0
    });
    assert_eq!(blamed(&node, other), 0);
}

/// Eight peers say that they have a block, and the fifth alone has it. The others give nothing, or leave one by one.
#[test]
fn peers_that_say_they_have_a_block_and_give_nothing_or_leave_hold_it_up_for_no_round() {
    // The wait for a proposal and for two votes.
    let round = Duration::from_millis(800);
    for leave in [false, true] {
        let (node, order) = watches(&format!("echo-{leave}"));
        let b = makes(&node, &[&pays(&node, 1)], None);
        let id = b.header.id();
        hears(&node, order[0], Said::Proposal(id, None));
        let mut peers: VecDeque<String> = (1..=8).map(|n| format!("127.0.0.{n}:9")).collect();
        let start = Instant::now();
        for at in &peers {
            says_at(at, &node, Message::Made(Box::new(Made::of(copy(&b))))).unwrap();
        }
        let fifth = peers.remove(4).unwrap();
        while !has(&node, &id) && start.elapsed() < 10 * round {
            node.makes();
            says_at(&fifth, &node, Message::Payments(id, copy(&b).txs)).unwrap();
            if let Some(at) = peers.pop_front().filter(|_| leave) {
                node.gone(at.parse().unwrap());
            }
            thread::sleep(Duration::from_millis(10));
        }
        assert!(start.elapsed() < round, "they leave: {leave}, {:?}", start.elapsed());
        assert_eq!(blamed(&node, &fifth), 0);
    }
}

/// A peer that speaks of votes, linked to `node`, and what it hears.
fn peers_with(node: &Arc<Test>) -> (TcpStream, Seal, Arc<Mutex<Vec<Message>>>) {
    let place = run(std::slice::from_ref(node))[0];
    let peer = super::hears(place, peer::PROTOCOL, 41);
    until(|| lock(&node.voting).len() == 1);
    peer
}

#[test]
fn a_peer_that_leaves_with_an_answer_owed_is_blamed_as_one_that_says_nothing() {
    let (node, order) = watches("leaves");
    let (mut stream, mut seal, heard) = peers_with(&node);
    let b = makes(&node, &[&pays(&node, 1)], None);
    hears(&node, order[0], Said::Proposal(b.header.id(), None));
    seal.send(&mut stream, &Message::Made(Box::new(Made::of(b))).encode()).unwrap();
    until(|| lock(&heard).iter().any(|said| matches!(said, Message::GetPayments(..))));
    let (start, before) = (Instant::now(), blamed(&node, "127.0.0.1:9"));
    stream.shutdown(std::net::Shutdown::Both).unwrap();
    until(|| blamed(&node, "127.0.0.1:9") > 0);
    assert!(before == 0 && start.elapsed() < Duration::from_secs(1), "{before}, {:?}", start.elapsed());
}

#[test]
fn a_peer_is_given_no_more_of_blocks_in_a_minute_than_its_share_and_is_told_so() {
    let (node, order) = watches("share");
    let b = makes(&node, &[&pays(&node, 1)], None);
    let id = b.header.id();
    hears(&node, order[0], Said::Proposal(id, None));
    brings(&node, b);
    let (mut stream, mut seal, heard) = peers_with(&node);
    let mut asks = |message: Message| seal.send(&mut stream, &message.encode()).unwrap();
    let count = |heard: &[Message]| {
        let given =
            heard.iter().filter_map(|said| if let Message::Payments(_, txs) = said { Some(txs.len()) } else { None });
        let given: Vec<usize> = given.collect();
        (given.len(), given.iter().sum::<usize>(), heard.iter().filter(|said| matches!(said, Message::Made(_))).count())
    };
    // Each question for a small block counts as one. A hundred at a time: a link drops an answer that comes while more
    // than `AHEAD` bytes wait there, and these are three times as long together.
    asks(Message::GetMade(id));
    for asked in (100..=600).step_by(100) {
        for _ in 0..100 {
            asks(Message::GetPayments(id, vec![0]));
        }
        until(|| count(&lock(&heard)).0 == asked);
    }
    asks(Message::GetMade(id));
    asks(Message::GetPayments(id, vec![0]));
    until(|| count(&lock(&heard)).0 == 601);
    assert_eq!(count(&lock(&heard)), (601, 599, 1));
}

/// The relays' nodes in a decision whose blocks are of the first turn of a step by the clock, and the payment of a coin
/// in the block of the turn before.
fn wide(name: &str) -> (Vec<Arc<Test>>, Tx) {
    let mut nodes = begun(name, 2);
    nodes.truncate(4);
    for node in &nodes {
        stands(node);
        node.set.store(anchor() + 4, Relaxed);
    }
    let coin = gives_coin(&nodes[0], 1);
    let b = makes(&nodes[0], &[&coin], None);
    for node in &nodes {
        let id = proposes(node, copy(&b));
        decides(node, &id);
        node.set.store(anchor() + 5, Relaxed);
    }
    assert!(turns::wide(anchor() + 5) && !turns::wide(anchor() + 4));
    (nodes, coin)
}

/// The block that `node` proposes in the turn its clock stands at.
fn proposal(node: &Test) -> Block {
    let made =
        || own(node).into_iter().find_map(|(_, said)| if let Said::Proposal(id, _) = said { Some(id) } else { None });
    until(|| {
        node.makes();
        node.decided();
        made().is_some()
    });
    lock(&node.forks).block(&made().unwrap()).unwrap()
}

/// Outputs in the open that take more than a turn's room, and less than a step's.
const LARGE: usize = 43_000;

#[test]
fn a_relay_makes_a_large_payment_a_block_of_its_own_in_the_turn_for_it_and_the_others_vote_for_it() {
    let (nodes, coin) = wide("large");
    let (large, small) = (spends(&nodes[0], &coin, LARGE, None), pays(&nodes[0], 2));
    let long_ago = Instant::now().checked_sub(Duration::from_secs(60)).unwrap();
    for node in &nodes {
        for tx in [&large, &small] {
            told(node, tx);
            lock(&node.pool).opens(&tx.id(), long_ago);
        }
        // Its place opens here: without its link a block may settle it a turn after that.
        node.makes();
    }
    let order = order(&nodes[0]);
    thread::sleep(Duration::from_secs(TURN));
    let b = proposal(&nodes[order[0]]);
    let id = b.header.id();
    assert_eq!(b.txs.iter().map(Tx::id).collect::<Vec<_>>(), [large.id()]);
    for at in &order[1..] {
        let node = &nodes[*at];
        hears(node, order[0], Said::Proposal(id, None));
        brings(node, copy(&b));
        listened(node);
        assert!(own(node).contains(&(0, Said::First(Some(id), None))), "{:?}", own(node));
    }
}

#[test]
fn a_large_payment_that_the_step_has_no_more_leaves_the_turn_to_those_that_wait_beside_it() {
    let (nodes, coin) = wide("too-late");
    // It may be in a block of the step before.
    let (large, small) = (spends(&nodes[0], &coin, LARGE, Some(RELAYS_FROM - 1)), pays(&nodes[0], 2));
    let maker = &nodes[order(&nodes[0])[0]];
    for tx in [&large, &small] {
        told(maker, tx);
    }
    let b = proposal(maker);
    assert_eq!(b.txs.iter().map(Tx::id).collect::<Vec<_>>(), [small.id()]);
}

/// The two files of what a relay signed, written in turn.
const FILES: [&str; 2] = ["votes", "votes2"];

/// The files of the `relay` of the test `name` as they are if it stops now.
fn files(name: &str, relay: usize) -> [Vec<u8>; 2] {
    FILES.map(|file| std::fs::read(folder(name, relay).join(file)).unwrap())
}

/// The same if it stopped as it wrote its last vote: the later of them, by the count after its hash, is not whole.
fn torn(name: &str, relay: usize) -> [Vec<u8>; 2] {
    let mut files = files(name, relay);
    let later = files.iter_mut().max_by_key(|bytes| u64::from_le_bytes(bytes[64..72].try_into().unwrap())).unwrap();
    later.truncate(later.len() / 2);
    files
}

fn folder(name: &str, relay: usize) -> std::path::PathBuf {
    std::env::temp_dir().join(format!("coin-node-{}-{name}-{relay}", std::process::id()))
}

/// The `relay` of the test `name` started again from its folder, with its `clock`, where it wrote the `votes`.
fn again(name: &str, relay: usize, clock: i64, votes: &[Vec<u8>; 2]) -> Test {
    let dir = folder(name, relay);
    FILES.iter().zip(votes).for_each(|(file, bytes)| std::fs::write(dir.join(file), bytes).unwrap());
    let node = restarts(name, relay, clock);
    stands(&node);
    node
}

/// The same with its folder as it is, before it comes to a decision.
fn restarts(name: &str, relay: usize, clock: i64) -> Test {
    let dir = folder(name, relay);
    let node = Node::open(&dir, false, Machine::here(), (|_, _| [0; 32]) as Work, (|_| true) as ProofOk).unwrap();
    let node = starts(node, relays().into_iter().nth(relay), clock);
    *lock(&node.ours) = dir.join("ours").exists().then(|| Ours::read(&dir));
    node
}

/// Has the relays `ours` in the file of names in `dir`.
fn names(dir: &std::path::Path, ours: &[usize]) {
    let line = |relay: &usize| crate::hex(&keys::node_name(relays()[*relay].key())) + "\n";
    std::fs::write(dir.join("ours"), ours.iter().map(line).collect::<String>()).unwrap();
    #[cfg(unix)]
    std::fs::set_permissions(dir.join("ours"), std::os::unix::fs::PermissionsExt::from_mode(0o600)).unwrap();
}

/// Links a peer to `node` that speaks of votes and reads nothing: what it is sent waits on the line.
fn unread(node: &Test) -> crate::Link {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let place = listener.local_addr().unwrap();
    let far = thread::spawn(move || link::accept(&mut listener.accept().unwrap().0, [8; 32]).is_ok());
    let mut stream = TcpStream::connect(place).unwrap();
    let (seal, _) = link::connect(&mut stream, [7; 64]).unwrap();
    assert!(far.join().unwrap());
    let (at, line) = ("127.0.0.1:9".parse().unwrap(), Line::new(seal, stream, Arc::default()));
    lock(&node.peers).push((at, line.clone()));
    lock(&node.voting).push((at, true));
    line
}

/// What the peer on `line` is sent of a relay's own blocks: those it proposes, each with none, and those it gives.
fn shown(line: &crate::Link) -> Vec<(hash::Digest, bool)> {
    let of = |bytes: &Vec<u8>| match Message::decode(bytes)? {
        Message::Made(made) => Some((made.block.header.id(), true)),
        Message::Vote(vote) => match vote.message.said {
            Said::Proposal(id, _) => Some((id, false)),
            _ => None,
        },
        _ => None,
    };
    lock(&line.waiting).messages.iter().filter_map(of).collect()
}

/// The block that `node` made for the turn its clock stands at, of a payment `with` which it is told.
fn kept(node: &Test, with: u8) -> hash::Digest {
    told(node, &pays(node, with));
    node.makes();
    let forks = lock(&node.forks);
    lock(&node.making).proposal(&forks, node.now(), 0).unwrap()
}

/// Lets the votes' turn come for longer than a round's waits.
fn passes_a_round(node: &Test) {
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(2) {
        node.makes();
        node.decided();
        thread::sleep(Duration::from_millis(50));
    }
}

#[test]
fn a_relay_s_block_leaves_it_only_once_it_has_written_down_that_it_proposes_it() {
    for lost in [None, Some(FILES[0]), Some(FILES[1])] {
        let name = format!("kept-{}", lost.unwrap_or("both"));
        let nodes = begun(&name, 2);
        let order = nodes[..4].iter().map(|node| stands(node)).collect::<Vec<_>>().swap_remove(0);
        let node = &nodes[order[0]];
        let line = unread(node);
        // It has no decision yet: the blocks it makes for the turns are its own alone, though a peer asks for one by
        // name.
        let mut made = [0; 64];
        for turn in 0..2 {
            node.set.store(anchor() + 2 + turn * TURN, Relaxed);
            made = kept(node, 1 + u8::try_from(turn).unwrap());
            says(node, Message::GetMade(made)).unwrap();
        }
        assert!(lock(&node.votes).decision().is_none() && shown(&line).is_empty());
        if let Some(file) = lost.map(|file| folder(&name, order[0]).join(file)) {
            // No file can take the name of a folder.
            std::fs::remove_file(&file).unwrap();
            std::fs::create_dir(&file).unwrap();
        }
        passes_a_round(node);
        assert_eq!(shown(&line), if lost.is_none() { vec![(made, false), (made, true)] } else { vec![] });
        assert_eq!(own(node).is_empty(), lost.is_some());
        assert!(asked(&line).is_empty(), "what it proposes it has");
    }
}

/// One that all others vote with stops this relay: it neither proposes nor votes, and makes no block. Once its file has
/// that name too and it is started again, it goes on in the same decision, which ends.
#[test]
fn a_relay_makes_and_signs_nothing_beside_one_that_its_file_does_not_name_and_goes_on_once_it_does() {
    let nodes = begun("ours", 2);
    let order = stands(&nodes[4]);
    let (node, dir) = (&nodes[order[0]], folder("ours", order[0]));
    names(&dir, &order[..3]);
    *lock(&node.ours) = Some(Ours::read(&dir));
    assert_eq!(stands(node), order);
    let (line, after, clock) = (unread(node), lock(&node.votes).after(), node.clock);
    told(node, &pays(node, 1));
    passes_a_round(node);
    let forks = lock(&node.forks);
    assert!(lock(&node.making).proposal(&forks, node.now(), 0).is_none());
    drop(forks);
    let b = makes(node, &[&pays(node, 1)], None);
    let first = Said::First(Some(b.header.id()), None);
    order[1..].iter().for_each(|relay| hears(node, *relay, first));
    passes_a_round(node);
    assert!(own(node).is_empty() && shown(&line).is_empty() && lock(&node.votes).voted().is_none());
    let votes = files("ours", order[0]);
    drop(nodes);

    names(&dir, &order);
    let node = again("ours", order[0], clock, &votes);
    let (line, id) = (unread(&node), kept(&node, 2));
    passes_a_round(&node);
    assert_eq!((lock(&node.votes).after(), shown(&line)), (after, vec![(id, false), (id, true)]));
    finishes(&node, &order[1..], id);
    node.decided();
    assert_eq!(lock(&node.forks).last().unwrap().at, (after.0 + 1, id));
}

/// The relay has no file of names, and nothing is final for longer than a root stays known once relays make the blocks.
/// Mined blocks carry payments made on the root of the last final one all that time, and with the file there and the
/// relay started again the decision that waited ends with the highest of them that has another on it.
#[test]
fn a_relay_without_its_file_of_names_ends_the_decision_that_waited_once_the_file_is_there() {
    let nodes = begun("nameless", 2);
    let order = stands(&nodes[4]);
    let (node, dir) = (&nodes[order[0]], folder("nameless", order[0]));
    *lock(&node.ours) = Some(Ours::read(&dir));
    stands_proven(node);
    let (after, clock) = (lock(&node.votes).after(), node.clock);
    let long = state::ANCHORS as u64 + 4;
    let [hour, soon, later, last] = [0, 1, long, long + 1].map(|steps| turns::MINED + steps * chain::TARGET);
    let [early, late] = [1, 2].map(|with| pays(node, with));
    told(node, &early);
    let mut mined = [0; 64];
    // Within the hour a mined block leaves out what waits.
    for (since, tx) in [(hour - 1, None), (soon, Some(&early)), (later, Some(&late)), (last, None)] {
        node.set.store(anchor() + since, Relaxed);
        if since == later {
            told(node, &late);
        }
        node.makes();
        node.decided();
        mines(node, 1);
        let forks = lock(&node.forks);
        let b = forks.light(&forks.mined_tip().unwrap()).unwrap();
        assert_eq!(b.header.last, after.1, "it names the anchor");
        assert!(b.header.difficulty > 0 && b.txs.iter().map(Tx::id).eq(tx.map(Tx::id)), "{since} seconds after it");
        if tx.is_some() {
            mined = b.header.id();
        }
    }
    passes_a_round(node);
    assert!(own(node).is_empty() && lock(&node.votes).after() == after);
    let (votes, now) = (files("nameless", order[0]), node.now());
    drop(nodes);

    names(&dir, &order);
    let node = again("nameless", order[0], clock, &votes);
    node.set.store(now, Relaxed);
    passes_a_round(&node);
    assert!(own(&node).contains(&(0, Said::Proposal(mined, None))), "{:?}", own(&node));
    finishes(&node, &order[1..], mined);
    node.decided();
    assert_eq!(lock(&node.forks).last().unwrap().at.1, mined);
    // And its own blocks go on from there.
    told(&node, &pays(&node, 3));
    until(|| {
        node.makes();
        let forks = lock(&node.forks);
        lock(&node.making).proposal(&forks, node.now(), 0).is_some()
    });
}

/// The file of each leaves another out. They hear each other, and none gives a vote. Until an hour has passed since the
/// last final block a mined one brings its reward alone; then it carries a payment, and each takes it.
#[test]
fn while_every_relay_signs_nothing_mined_blocks_carry_payments_after_an_hour() {
    let nodes = begun("all-silent", 2);
    for node in &nodes[..4] {
        *lock(&node.ours) = Some(Ours::naming([keys::node_name(node.identity.key())]));
    }
    for node in &nodes {
        stands_proven(node);
    }
    let after = lock(&nodes[0].votes).after();
    run(&nodes);
    until(|| nodes[1..].iter().all(|node| !lock(&node.peers).is_empty()));
    let tx = pays(&nodes[4], 1);
    for node in &nodes {
        told(node, &tx);
    }
    let mines_at = |since: u64| {
        for node in &nodes {
            node.set.store(anchor() + since, Relaxed);
        }
        mines(&nodes[4], 1);
        let mined = lock(&nodes[4].forks).mined_tip().unwrap();
        assert_eq!(lock(&nodes[4].forks).header(&mined).unwrap().last, after.1, "it names the anchor");
        until(|| nodes.iter().all(|node| lock(&node.forks).mined_tip() == Some(mined)));
        let carried = |node: &Arc<Test>| lock(&node.forks).light(&mined).unwrap().txs.iter().map(Tx::id).collect();
        nodes.iter().map(carried).collect::<Vec<Vec<_>>>()
    };
    assert!(mines_at(turns::MINED - 1).iter().all(Vec::is_empty));
    assert!(mines_at(turns::MINED + 1).iter().all(|txs| *txs == [tx.id()]));
    // With another on it that one could be made final.
    assert!(mines_at(turns::MINED + 1 + chain::TARGET).iter().all(Vec::is_empty));
    for node in &nodes[..4] {
        passes_a_round(node);
        assert!(own(node).is_empty() && lock(&node.votes).after() == after);
    }
}

/// Of a block it had only made nobody knows. One it had written down that it proposes is that round's.
#[test]
fn a_relay_that_stopped_with_a_block_of_its_own_proposes_no_second_one_in_a_round() {
    for proposed in [false, true] {
        let name = format!("own-{proposed}");
        let nodes = begun(&name, 2);
        let order = nodes[..4].iter().map(|node| stands(node)).collect::<Vec<_>>().swap_remove(0);
        let node = &nodes[order[0]];
        let (first, clock) = (kept(node, 1), node.clock);
        let mut votes = files(&name, order[0]);
        if proposed {
            until(|| {
                node.decided();
                own(node).len() == 2
            });
            // It stopped before its first vote.
            let last = lock(&node.votes).rests().pop().unwrap();
            assert_eq!(last.message.said, Said::First(Some(first), None));
            votes = torn(&name, order[0]);
        }
        drop(nodes);

        let node = again(&name, order[0], clock, &votes);
        let (line, other) = (unread(&node), kept(&node, 2));
        assert_ne!(first, other);
        passes_a_round(&node);
        // What it signed goes out again as it was, and then its block, which is here still.
        let id = if proposed { first } else { other };
        assert_eq!(shown(&line), [(id, false), (id, true)]);
        assert_eq!(asked(&line), [] as [[u8; 64]; 0]);
        let proposals: Vec<_> = own(&node).into_iter().filter(|(_, said)| matches!(said, Said::Proposal(..))).collect();
        assert_eq!(proposals, [(0, Said::Proposal(id, None))]);
    }
}

/// A relay writes the proof of a final block down before it writes that the block is final, and only there. Of the two
/// files the later holds: it has the block final again by the proof, and where the proof is gone it keeps the block, asks
/// for the proof and has it on the disk once it comes.
#[test]
fn a_relay_that_stopped_as_a_block_became_final_goes_by_the_later_of_its_two_files() {
    let nodes = begun("filed", 2);
    let (node, dir) = (&nodes[0], folder("filed", 0));
    stands(node);
    let before = std::fs::read(dir.join("final")).unwrap();
    let (id, clock) = (proposes(node, makes(node, &[&pays(node, 1)], None)), node.clock);
    let shows = proof(lock(&node.votes).after(), id, &relays()[1..]);
    node.proves(&shows, "127.0.0.1:9".parse().unwrap()).unwrap();
    assert_eq!(last(node), Some(RELAYS_FROM));
    let written = forks::last(&dir).unwrap().unwrap();
    assert!(written.at == (RELAYS_FROM, id) && written.proof.is_empty());
    drop(nodes);
    let after = std::fs::read(dir.join("final")).unwrap();
    let opens = || {
        let node = restarts("filed", 0, clock);
        node.set.store(anchor() + 3, Relaxed);
        knows(&node);
        node
    };
    let stood = |node: &Test| lock(&node.forks).last().unwrap().at.0;

    std::fs::write(dir.join("final"), before).unwrap();
    let node = opens();
    assert_eq!(stood(&node), RELAYS_FROM - 1);
    node.decided();
    assert_eq!(stood(&node), RELAYS_FROM, "by the proof alone");
    drop(node);
    assert_eq!(std::fs::read(dir.join("final")).unwrap(), after);

    let file = dir.join("finals").join(shows.after.0.to_string());
    let whole = std::fs::read(&file).unwrap();
    std::fs::write(&file, &whole[..whole.len() / 2]).unwrap();
    let node = opens();
    let line = unread(&node);
    let asks = || {
        lock(&node.voting).iter_mut().for_each(|(_, greeted)| *greeted = false);
        node.decided();
        let asks = |bytes: &Vec<u8>| matches!(Message::decode(bytes), Some(Message::GetProof(block)) if block == id);
        std::mem::take(&mut lock(&line.waiting).messages).iter().any(asks)
    };
    assert_eq!(stood(&node), RELAYS_FROM, "the block stays final");
    assert!(asks() && lock(&node.votes).proof_of(&id).is_none());
    let mut forged = shows.clone();
    forged.votes[0].1[9] ^= 1;
    assert!(node.proves(&forged, "192.0.2.1:9".parse().unwrap()).is_err());
    assert!(asks());
    node.proves(&shows, "127.0.0.1:9".parse().unwrap()).unwrap();
    assert!(!asks() && lock(&node.votes).proof_of(&id) == Some(&shows));
    drop(node);
    assert!(std::fs::read(&file).unwrap() == whole, "as it was");

    // Where the folder of proofs cannot be written, the file `final` has the next one whole.
    std::fs::rename(dir.join("finals"), dir.join("aside")).unwrap();
    std::fs::write(dir.join("finals"), "no folder").unwrap();
    let node = opens();
    node.decided();
    node.set.store(anchor() + 5, Relaxed);
    let id = proposes(&node, makes(&node, &[], None));
    let shows = proof(lock(&node.votes).after(), id, &relays()[1..]);
    node.proves(&shows, "127.0.0.1:9".parse().unwrap()).unwrap();
    let written = forks::last(&dir).unwrap().unwrap();
    assert!(written.at == (RELAYS_FROM + 1, id) && written.proof == shows.encode());
}

/// The block that `node` shows to who asks for its newest final one, and who signed that; none if it shows none.
fn newest(node: &Test) -> Option<(hash::Digest, usize)> {
    match peer::served(&Message::GetNewest, &lock(&node.forks)) {
        Some(Message::Final(proof)) => Some((proof.block, proof.votes.len())),
        Some(Message::Missing(_)) => None,
        _ => panic!("no answer"),
    }
}

/// The last final block of `node`.
fn stood(node: &Test) -> (u64, hash::Digest) {
    lock(&node.forks).last().unwrap().at
}

/// A node that is no relay writes no proof with its last final block. One that was cut off shows that block again once
/// a peer has brought a proof that holds, and at once after a stop.
#[test]
fn a_node_that_was_cut_off_shows_its_newest_final_block_once_a_peer_has_brought_the_proof() {
    let node = alone("newest", 2);
    knows(&node);
    let (clock, from) = (node.clock, "127.0.0.1:9".parse().unwrap());
    let opens = || {
        let node = restarts("newest", 4, clock);
        node.set.store(anchor() + 4, Relaxed);
        knows(&node);
        node
    };
    // A mined block names the first decision: the proof of that one lies on the disk at once.
    let before = proposes(&node, makes(&node, &[], None));
    let shows = proof(lock(&node.votes).after(), before, &relays()[1..]);
    node.proves(&shows, from).unwrap();
    node.set.store(anchor() + 3, Relaxed);
    let first = proposes(&node, makes(&node, &[&pays(&node, 1)], None));
    let shows = proof(lock(&node.votes).after(), first, &relays()[1..]);
    node.proves(&shows, from).unwrap();
    assert_eq!(newest(&node), Some((first, 3)));
    drop(node);

    let node = opens();
    assert_eq!((stood(&node), newest(&node)), ((RELAYS_FROM + 1, first), None));
    node.proves(&proof(shows.after, first, &relays()[2..]), from).unwrap();
    assert_eq!(newest(&node), None, "two of four are not enough");
    node.proves(&shows, from).unwrap();
    assert_eq!(newest(&node), Some((first, 3)));
    node.proves(&proof(shows.after, first, &relays()), from).unwrap();
    assert_eq!(newest(&node), Some((first, 3)), "it has one");
    node.stop().unwrap();
    drop(node);

    let node = opens();
    assert_eq!(newest(&node), Some((first, 3)));
    node.decided();
    let next = proposes(&node, makes(&node, &[], None));
    let later = proof(lock(&node.votes).after(), next, &relays()[..3]);
    node.proves(&later, from).unwrap();
    assert_eq!(newest(&node), Some((next, 3)));
    drop(node);

    let node = opens();
    node.proves(&shows, from).unwrap();
    assert_eq!((stood(&node), newest(&node)), ((RELAYS_FROM + 2, next), None), "not that of the block before");
}

/// A relay has the proof in a folder of its own. Where a cut-off broke it off there, it shows none until a peer brings
/// it.
#[test]
fn a_relay_that_was_cut_off_shows_its_newest_final_block_at_once() {
    let nodes = begun("newest-own", 2);
    let (node, dir) = (&nodes[0], folder("newest-own", 0));
    stands(node);
    let (id, clock) = (proposes(node, makes(node, &[], None)), node.clock);
    let shows = proof(lock(&node.votes).after(), id, &relays()[1..]);
    node.proves(&shows, "127.0.0.1:9".parse().unwrap()).unwrap();
    drop(nodes);
    assert_eq!(forks::last(&dir).unwrap().unwrap().proof.len(), 0);
    assert_eq!(newest(&restarts("newest-own", 0, clock)), Some((id, 3)));

    let file = dir.join("finals").join(shows.after.0.to_string());
    let whole = std::fs::read(&file).unwrap();
    std::fs::write(&file, &whole[..whole.len() / 2]).unwrap();
    let node = restarts("newest-own", 0, clock);
    assert_eq!((stood(&node), newest(&node)), ((RELAYS_FROM, id), None));
}

/// The proof of another final block in a relay's folder, one of the same height or the one before it, is not taken for
/// its last final block's.
#[test]
fn a_relay_that_was_cut_off_takes_no_proof_of_another_block_for_its_newest_final_one() {
    let nodes = begun("newest-other", 2);
    let clock = nodes[0].clock;
    let file = |relay: usize, after: u64| folder("newest-other", relay).join("finals").join(after.to_string());
    let ends = |node: &Test, txs: &[&Tx]| {
        let id = proposes(node, makes(node, txs, None));
        let shows = proof(lock(&node.votes).after(), id, &relays()[1..]);
        node.proves(&shows, "127.0.0.1:9".parse().unwrap()).unwrap();
        id
    };
    nodes[..2].iter().for_each(|node| _ = stands(node));
    let (first, other) = (ends(&nodes[0], &[]), ends(&nodes[1], &[&pays(&nodes[1], 1)]));
    assert_ne!(first, other);
    nodes[1].set.store(anchor() + 4, Relaxed);
    let next = ends(&nodes[1], &[]);
    drop(nodes);

    std::fs::copy(file(1, RELAYS_FROM - 1), file(0, RELAYS_FROM - 1)).unwrap();
    std::fs::remove_file(file(1, RELAYS_FROM)).unwrap();
    for (relay, at) in [(0, (RELAYS_FROM, first)), (1, (RELAYS_FROM + 1, next))] {
        let node = restarts("newest-other", relay, clock);
        assert!(lock(&node.votes).newest().is_some_and(|proof| proof.block == other), "it reads that one");
        assert_eq!((stood(&node), newest(&node)), (at, None), "relay {relay}");
    }
}

/// All four relays are cut off at once after a block of theirs became final and each has voted on the next. Each comes
/// back with the proof of that block, out of its own folder, and with the votes it gave, and they make the next one.
#[test]
fn relays_that_are_all_cut_off_at_once_show_their_newest_final_block_and_go_on_from_it() {
    let nodes = begun("cut-all", 2);
    nodes[..4].iter().for_each(|node| _ = stands(node));
    let (b, clock) = (makes(&nodes[0], &[], None), nodes[0].clock);
    let id = b.header.id();
    let after = lock(&nodes[0].votes).after();
    let says_first = |(at, node): (usize, &Arc<Test>)| {
        proposes(node, copy(&b));
        // By the other three: one with this relay's own vote, which its file does not have, would put that file aside.
        let others: Vec<_> = (0..).zip(relays()).filter(|(n, _)| *n != at).map(|(_, relay)| relay).collect();
        node.proves(&proof(after, id, &others), "127.0.0.1:9".parse().unwrap()).unwrap();
        node.set.store(anchor() + 4, Relaxed);
        until(|| {
            node.makes();
            node.decided();
            own(node).iter().any(|(_, said)| matches!(said, Said::First(..)))
        });
        own(node)
    };
    let votes: Vec<_> = nodes[..4].iter().enumerate().map(says_first).collect();
    drop(nodes);

    let nodes: Vec<_> = (0..4).map(|relay| Arc::new(restarts("cut-all", relay, clock))).collect();
    for (node, votes) in nodes.iter().zip(&votes) {
        assert_eq!((stood(node), newest(node)), ((RELAYS_FROM, id), Some((id, 3))));
        node.set.store(anchor() + 4, Relaxed);
        knows(node);
        node.decided();
        assert!(votes.iter().all(|vote| own(node).contains(vote)), "it has said what it said before");
    }
    run(&nodes);
    until(|| nodes.iter().all(|node| newest(node).is_some_and(|(block, _)| block != id)));
    for node in &nodes {
        let forks = lock(&node.forks);
        assert_eq!(forks.at(usize::try_from(RELAYS_FROM).unwrap()), Some(id));
        assert_eq!(forks.header(&forks.last().unwrap().at.1).unwrap().difficulty, 0, "a relay's block");
    }
}

/// The proof is in its folder first: a relay cut off between the two finds the block final by that.
#[test]
fn a_relay_has_a_proof_on_the_disk_before_it_writes_that_the_block_is_final() {
    let nodes = begun("ordered", 2);
    let (node, dir) = (&nodes[0], folder("ordered", 0));
    stands(node);
    let before = std::fs::read(dir.join("final")).unwrap();
    let (id, clock) = (proposes(node, makes(node, &[], None)), node.clock);
    let shows = proof(lock(&node.votes).after(), id, &relays()[1..]);
    // The second of the two writes fails.
    std::fs::create_dir(dir.join("final.new")).unwrap();
    node.proves(&shows, "127.0.0.1:9".parse().unwrap()).unwrap();
    drop(nodes);
    std::fs::remove_dir(dir.join("final.new")).unwrap();
    assert_eq!(std::fs::read(dir.join("final")).unwrap(), before);
    let node = restarts("ordered", 0, clock);
    node.set.store(anchor() + 3, Relaxed);
    assert_eq!(lock(&node.forks).last().unwrap().at.0, RELAYS_FROM - 1);
    node.decided();
    assert_eq!(last(&node), Some(RELAYS_FROM));
    assert_eq!(lock(&node.votes).proof_of(&id), Some(&shows));
}

/// It is told of the block anew, which it has, and goes by what it finds of it again.
#[test]
fn a_relay_that_stopped_between_its_two_votes_gives_the_second_and_none_for_another_block() {
    let nodes = begun("between", 2);
    let order = nodes[..4].iter().map(|node| stands(node)).collect::<Vec<_>>().swap_remove(0);
    let node = &nodes[order[1]];
    let b = makes(node, &[&pays(node, 1)], None);
    gives_both(node, &order, 1, &b);
    drop(nodes);
    let id = b.header.id();
    let (first, second) = (Said::First(Some(id), None), Said::Second(Some(id)));

    // Another block is proposed in that round: it may give a vote for none, if its wait is over by then.
    let between = torn("between", order[1]);
    let node = again("between", order[1], 0, &between);
    assert_eq!(own(&node), [(0, first)]);
    let other = makes(&node, &[&pays(&node, 2)], None);
    hears(&node, order[0], Said::Proposal(other.header.id(), None));
    listened(&node);
    brings(&node, other);
    assert!(own(&node).iter().all(|said| [(0, first), (0, Said::Second(None))].contains(said)));
    drop(node);

    let node = again("between", order[1], 0, &between);
    hears(&node, order[0], Said::Proposal(id, None));
    listened(&node);
    node.makes();
    assert_eq!(own(&node), [(0, first), (0, second)]);
    assert_eq!(last(&node), None);
    for relay in [order[0], order[2]] {
        hears(&node, relay, second);
    }
    assert_eq!(last(&node), Some(RELAYS_FROM), "and the block is final");
}

/// Has the `relay` of the test `name` refuse the block `id` when it starts again, as after it stopped half way through
/// that one.
fn half_way(name: &str, relay: usize, id: &hash::Digest) {
    std::fs::write(folder(name, relay).join("refused"), [&id[..], &[0]].concat()).unwrap();
}

/// Once it is started again it neither gives its second vote for the block, which was proposed as before, nor one for
/// another. The others make the block final, and it takes it then.
#[test]
fn a_relay_that_stopped_half_way_through_a_block_it_voted_for_says_no_more_on_it_and_takes_it_once_it_is_final() {
    let nodes = begun("half", 2);
    let order = nodes[..4].iter().map(|node| stands(node)).collect::<Vec<_>>().swap_remove(0);
    let node = &nodes[order[1]];
    let b = makes(node, &[&pays(node, 1)], None);
    gives_both(node, &order, 1, &b);
    drop(nodes);
    let id = b.header.id();
    half_way("half", order[1], &id);
    let node = again("half", order[1], 0, &torn("half", order[1]));
    assert!(lock(&node.forks).refuses(&id));
    hears(&node, order[0], Said::Proposal(id, None));
    listened(&node);
    until_says(&node, 0, Said::Second(None));
    assert_eq!(own(&node), [(0, Said::First(Some(id), None)), (0, Said::Second(None))]);
    for relay in [order[0], order[2], order[3]] {
        hears(&node, relay, Said::Second(Some(id)));
    }
    assert_eq!(last(&node), Some(RELAYS_FROM));
    let forks = lock(&node.forks);
    assert!(forks.last().unwrap().at.1 == id && !forks.refuses(&id));
    assert!(!folder("half", order[1]).join("refused").exists());
}

/// The other two gave the block both their votes, and nobody hands the proposal on: the one that comes back gives its
/// second vote for none once its wait is over, and the next round has the block again.
#[test]
fn a_relay_that_stopped_between_its_two_votes_goes_on_with_the_others_though_the_proposer_is_gone() {
    goes_on_without_the_proposer("gone", false);
}

/// The same, though it stopped half way through that block: two of four are bound to it and one is gone, so without this
/// one's votes no block could be final any more.
#[test]
fn a_relay_that_stopped_half_way_through_a_block_two_others_are_bound_to_makes_it_final_with_them() {
    goes_on_without_the_proposer("gone-half", true);
}

fn goes_on_without_the_proposer(name: &str, half: bool) {
    // It is the one that proposes in the next round, and then one that is not.
    for back in [1, 2] {
        let name = format!("{name}-{back}");
        let nodes = begun(&name, 2);
        let order = nodes[..4].iter().map(|node| stands(node)).collect::<Vec<_>>().swap_remove(0);
        let b = makes(&nodes[order[0]], &[&pays(&nodes[0], 1)], None);
        let mut three: Vec<_> = order[1..].iter().map(|relay| nodes[*relay].clone()).collect();
        drop(nodes);
        for (at, node) in (1..).zip(&three) {
            gives_both(node, &order, at, &b);
        }
        let clock = three.remove(back - 1).clock;
        let id = b.header.id();
        if half {
            half_way(&name, order[back], &id);
        }
        let returned = Arc::new(again(&name, order[back], clock, &torn(&name, order[back])));
        assert_eq!(lock(&returned.forks).refuses(&id), half);
        assert_eq!(own(&returned), [(0, Said::First(Some(id), None))]);
        three.insert(back - 1, returned);
        for node in &three {
            node.set.store(0, Relaxed);
        }
        run(&three);

        let said = std::cell::RefCell::new(BTreeSet::new());
        within(1, || {
            if last(&three[back - 1]).is_none() {
                said.borrow_mut().extend(own(&three[back - 1]));
            }
            at_least(&three, RELAYS_FROM)
        });
        let seconds: Vec<_> = said.take().into_iter().filter(|(_, said)| matches!(said, Said::Second(_))).collect();
        assert_eq!(seconds[0], (0, Said::Second(None)));
        assert!(seconds.windows(2).all(|two| two[0].0 < two[1].0), "one a round: {seconds:?}");
        for node in &three {
            assert_eq!(lock(&node.forks).at(usize::try_from(RELAYS_FROM).unwrap()), Some(id));
            assert!(lock(&node.votes).proof_of(&id).unwrap().round > 0);
            assert!(!lock(&node.forks).refuses(&id));
        }
        assert!(!folder(&name, order[back]).join("refused").exists());
        // Blocks go on, and nothing it said is against anything else it said.
        let tx = pays(&three[0], 3);
        told(&three[0], &tx);
        within(2, || three.iter().all(|node| holds(node, &tx).is_some()));
        assert!(three.iter().all(|node| lock(&node.wrongs).is_empty()));
    }
}

/// A place is open whose link it was not shown, so it has no block of its own yet. That proposal and its block, which has
/// the link, are all it hears.
#[test]
fn a_relay_that_waits_for_a_places_link_has_no_block_of_its_own_and_votes_for_the_first_one_proposed() {
    let nodes = begun("blockless", 2);
    let order = nodes[..4].iter().map(|node| stands(node)).collect::<Vec<_>>().swap_remove(0);
    let (place, by) = drawn(&nodes[0]);
    let node = order[1..].iter().map(|at| &nodes[*at]).find(|node| Some(keys::node_name(node.identity.key())) != by);
    let node = node.unwrap();
    node.set.store(anchor() + PLACE, Relaxed);
    let b = makes(node, &[&pays(node, 1)], Some(link_of(node, by.unwrap(), place)));
    let id = b.header.id();
    hears(node, order[0], Said::Proposal(id, None));
    // Once: a turn later it would make one without the link.
    node.makes();
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(2) {
        node.decided();
        thread::sleep(Duration::from_millis(50));
    }
    let forks = lock(&node.forks);
    assert!(lock(&node.making).proposal(&forks, node.now(), 0).is_none());
    drop(forks);
    assert!(lock(&node.votes).decision().is_none(), "one relay's proposal of a block that is not here");
    brings(node, b);
    until(|| {
        node.decided();
        !own(node).is_empty()
    });
    assert_eq!(own(node), [(0, Said::First(Some(id), None))]);
}

#[test]
fn a_block_that_comes_while_a_relay_listens_is_taken_and_has_its_vote_once_that_is_over() {
    let nodes = begun("hears", 2);
    let order = nodes[..4].iter().map(|node| stands(node)).collect::<Vec<_>>().swap_remove(0);
    let (votes, clock) = (files("hears", order[2]), nodes[order[2]].clock);
    drop(nodes);
    let node = again("hears", order[2], clock, &votes);
    let b = makes(&node, &[&pays(&node, 1)], None);
    let id = b.header.id();
    hears(&node, order[0], Said::Proposal(id, None));
    brings(&node, b);
    node.decided();
    assert!(has(&node, &id) && own(&node).is_empty() && lock(&node.votes).decision().is_none());
    listened(&node);
    assert_eq!(own(&node), [(0, Said::First(Some(id), None))]);
}

/// Of one relay's votes on each node: those of two of the four are more than a third of the coins, and so a reason by
/// themselves.
#[test]
fn before_a_decision_begins_the_blocks_of_its_first_two_rounds_are_fetched_and_a_good_one_begins_it() {
    let begun = |node: &Test| {
        node.decided();
        lock(&node.votes).decision().is_some()
    };
    let (node, order) = watches("reason");
    let line = unread(&node);
    // It settles nothing and holds no payment, and is as good as any.
    let bare = makes(&node, &[], None);
    let id = bare.header.id();
    for (round, id) in [(0, id), (0, [1; 64]), (1, [2; 64]), (4, [3; 64])] {
        hears_in(&node, order[0], round, Said::Proposal(id, None));
    }
    passes_a_round(&node);
    let fetched: BTreeSet<_> = asked(&line).into_iter().collect();
    assert_eq!(fetched, BTreeSet::from([id]), "no second one in a round, none out of turn and none of a later round");
    brings(&node, bare);
    assert!(has(&node, &id) && begun(&node));

    let (node, order) = watches("reason-next");
    let line = unread(&node);
    let mut paid = makes(&node, &[&pays(&node, 1)], None);
    paid.names(1);
    let id = paid.header.id();
    hears_in(&node, order[1], 1, Said::Proposal(id, None));
    passes_a_round(&node);
    assert!(asked(&line).contains(&id) && !begun(&node));
    brings(&node, paid);
    assert!(begun(&node));
    let before = asked(&line).len();
    passes_a_round(&node);
    assert_eq!(asked(&line).len(), before, "what was fetched is there");
}

/// Has `node` hear that two of the four came to the `round` and vote for no block in it.
fn comes_to(node: &Test, two: [usize; 2], round: u32) {
    for by in two {
        hears_in(node, by, round, Said::First(None, None));
    }
}

/// Which of the relays made the block `id`, the next after `node`'s last one: by the round the block names, as whoever
/// reads the chain has it, and that is the one whose turn it was in the votes.
fn maker(node: &Test, id: &hash::Digest) -> usize {
    let (forks, votes) = (lock(&node.forks), lock(&node.votes));
    let (state, b) = (forks.state(), forks.block(id).unwrap());
    let name = state::maker(state.course().unwrap(), state.blocks() - 1, &b);
    assert_eq!(name, votes.turn(b.round));
    relays().iter().position(|relay| Some(keys::node_name(relay.key())) == name).unwrap()
}

/// Waits until `node` has said so in the `round`.
fn until_says(node: &Test, round: u32, said: Said) {
    until(|| {
        node.decided();
        own(node).contains(&(round, said))
    });
}

#[test]
fn a_block_that_names_another_round_has_no_vote_and_the_next_round_goes_on() {
    let nodes = begun("round", 2);
    let order = nodes[..4].iter().map(|node| stands(node)).collect::<Vec<_>>().swap_remove(0);
    let (node, two) = (&nodes[order[2]], [order[0], order[3]]);
    let [early, next] = [1, 2].map(|with| {
        let mut b = makes(node, &[&pays(node, with)], None);
        b.names(1);
        b
    });
    let [id, good] = [&early, &next].map(|b| b.header.id());
    hears(node, order[0], Said::Proposal(id, None));
    hears_in(node, order[1], 1, Said::Proposal(good, None));
    brings(node, early);
    brings(node, next);
    assert!(has(node, &id) && has(node, &good));
    comes_to(node, two, 0);
    until_says(node, 0, Said::First(None, None));
    comes_to(node, two, 1);
    until_says(node, 1, Said::First(Some(good), None));
    assert_eq!(maker(node, &good), order[1], "the first round had no block");
    assert!(own(node).iter().all(|(_, said)| *said != Said::First(Some(id), None)));
}

#[test]
fn a_block_proposed_again_on_two_thirds_keeps_its_round_and_has_the_vote() {
    let nodes = begun("round-again", 2);
    let order = nodes[..4].iter().map(|node| stands(node)).collect::<Vec<_>>().swap_remove(0);
    let node = &nodes[order[2]];
    let b = makes(node, &[&pays(node, 1)], None);
    let id = b.header.id();
    hears(node, order[0], Said::Proposal(id, None));
    brings(node, b);
    for by in [order[0], order[1], order[3]] {
        hears(node, by, Said::First(Some(id), None));
    }
    until_says(node, 0, Said::Second(Some(id)));
    hears_in(node, order[1], 1, Said::Proposal(id, Some(0)));
    comes_to(node, [order[0], order[3]], 1);
    until_says(node, 1, Said::First(Some(id), Some(0)));
    assert_eq!(lock(&node.forks).block(&id).unwrap().round, 0);
    assert_eq!(maker(node, &id), order[0], "though another proposed it last");
}

/// Of four its turn is in the first round and in the fifth.
#[test]
fn a_relay_whose_turn_comes_again_proposes_another_block_that_names_the_new_round() {
    let nodes = begun("round-twice", 2);
    let order = nodes[..4].iter().map(|node| stands(node)).collect::<Vec<_>>().swap_remove(0);
    let node = &nodes[order[0]];
    let proposed = |count: usize| {
        let all = || {
            let said = own(node).into_iter();
            let ids =
                said.filter_map(|(at, said)| if let Said::Proposal(id, None) = said { Some((at, id)) } else { None });
            ids.collect::<Vec<_>>()
        };
        until(|| {
            node.makes();
            node.decided();
            all().len() == count
        });
        all()
    };
    kept(node, 1);
    let first = proposed(1);
    node.set.store(node.now() + TURN, Relaxed);
    comes_to(node, [order[1], order[2]], 4);
    let both = proposed(2);
    assert!(both[..1] == first && both[1].1 != first[0].1);
    for ((round, id), named) in both.into_iter().zip([0, 4]) {
        let b = lock(&node.forks).block(&id).unwrap();
        assert_eq!((round, b.round, b.rooted()), (named, named, true));
    }
}

/// The link of the relay `by` for `place`, at the end that `node` knows.
fn link_of(node: &Test, by: [u8; 32], place: u64) -> Link {
    let relay = relays().into_iter().find(|relay| keys::node_name(relay.key()) == by).unwrap();
    let down = lock(&node.forks).state().course().unwrap().down(&by, place).unwrap();
    *turns::link(&by, &relay.links(UNTIL), down)
}

/// Before its place is open too, when nothing is done with it yet, and by whoever sent it.
#[test]
fn a_link_is_checked_as_it_comes_and_a_false_one_shuts_its_sender_out() {
    let node = alone("links", 1);
    let (place, by) = drawn(&node);
    let (link, [good, bad, late]) = (link_of(&node, by.unwrap(), place), ["127.0.0.2:9", "127.0.0.3:9", "127.0.0.4:9"]);
    let sends = |at: &str, link: Link| says_at(at, &node, Message::Place(place, Box::new(link)));
    assert!(sends(bad, [7; 64]).is_err());
    assert_eq!(blamed(&node, bad), FORGED);
    assert!(sends(good, link).is_ok());
    // One is there now, so another is not looked at.
    assert!(sends(late, [7; 64]).is_ok());
    assert_eq!([good, late].map(|at| blamed(&node, at)), [0, 0]);
    node.set.store(anchor() + PLACE, Relaxed);
    node.makes();
    let [with, without] = [Some(link), None].map(|link| proposes(&node, makes(&node, &[], link)));
    thread::sleep(Duration::from_secs(2 * TURN));
    assert!(!takes(&node, &without), "it is known here since the place is open, however long that is");
    node.set.store(anchor() + PLACE + TURN, Relaxed);
    assert!(takes(&node, &with));
}

/// A relay whose clock is far behind takes none of the others' blocks and stays at its decision, where it soon has no
/// room for their votes: what they propose there and later shows it all the same.
#[test]
fn a_relay_is_told_that_its_clock_is_behind_by_the_blocks_it_does_not_take() {
    let node = begun("clock", 0).swap_remove(0);
    stands(&node);
    let block = makes(&node, &[&pays(&node, 1)], None);
    let sends = |relay: usize, later: u64, message: finality::Message| {
        let mut vote = votes(&node, &relays()[relay], message.round, message.said);
        vote.after.0 += later;
        *vote.signature = relays()[relay].vote(&vote.signed(), [3; 32]);
        let mut peer = Peer::new(&lock(&node.forks)).0;
        node.final_said("127.0.0.1:9".parse().unwrap(), &mut peer, Message::Vote(Box::new(vote)))
    };
    let proposes = |relay: usize, later: u64| {
        let mut b = Block::decode(&block.encode()).unwrap();
        b.header.time += 100 + 10 * later + relay as u64;
        let said = Said::Proposal(b.header.id(), None);
        sends(relay, later, finality::Message { round: 0, said }).unwrap();
        says(&node, Message::Made(Box::new(Made::of(b)))).unwrap();
        lock(&node.clocks).told().1
    };
    assert!(!proposes(1, 0) && !proposes(2, 0) && !proposes(1, 1), "one relay's two are a quarter of the coins");
    for round in 0..20 {
        sends(2, 1, finality::Message { round, said: Said::First(None, None) }).unwrap();
    }
    assert!(proposes(2, 2), "and another's are half");
    assert_eq!(last(&node), None, "none of them was taken");
    // One that has no room here is checked for this alone, and a false one is its sender's fault.
    let mut vote = votes(&node, &relays()[2], 0, Said::Proposal([5; 64], None));
    vote.after.0 += 3;
    let mut peer = Peer::new(&lock(&node.forks)).0;
    assert!(node.final_said("127.0.0.1:8".parse().unwrap(), &mut peer, Message::Vote(Box::new(vote))).is_err());
}

/// The others give their first votes for none each time it proposes, and a block of another becomes final.
#[test]
fn a_relay_is_told_that_the_others_did_not_take_its_last_three_blocks() {
    let node = begun("refused", 0).swap_remove(0);
    stands(&node);
    let mut refused = 0;
    for n in 1..40 {
        assert_eq!(lock(&node.clocks).told(), (refused == 3, false), "after {refused}");
        if refused == 3 {
            return;
        }
        node.set.store(anchor() + 2 + u64::from(n) * TURN, Relaxed);
        told(&node, &pays(&node, 20 + n));
        let first = lock(&node.votes).turn(0) == Some(keys::node_name(node.identity.key()));
        // It makes a block at a place whose relay shows no link only once a turn has passed there.
        until(|| {
            node.makes();
            node.decided();
            let proposed = || own(&node).iter().any(|(round, said)| *round == 0 && matches!(said, Said::Proposal(..)));
            if first { proposed() } else { lock(&node.votes).decision().is_some() }
        });
        if first {
            for relay in 1..4 {
                hears(&node, relay, Said::First(None, None));
            }
            refused += 1;
        }
        let other = makes(&node, &[&pays(&node, n + 60)], None);
        let id = proposes(&node, other);
        decides(&node, &id);
        node.makes();
    }
    panic!("it proposed {refused} times only");
}

#[test]
fn a_block_that_settles_nothing_is_taken_and_a_place_passes_without_its_link_only_after_a_turn() {
    let node = alone("places", 3);
    let bare = proposes(&node, makes(&node, &[], None));
    assert!(takes(&node, &bare), "no place is open");
    // The first place opens. The relay drawn for it has a link.
    node.set.store(anchor() + PLACE, Relaxed);
    node.makes();
    let opened = Instant::now();
    let (place, by) = lock(&node.forks).state().course().unwrap().open(node.now()).unwrap();
    let link = link_of(&node, by.unwrap(), place);
    let unlinked = proposes(&node, makes(&node, &[], None));
    let early = takes(&node, &unlinked);
    // A voter waits a turn, less three tenths for its clock.
    let waited = || opened.elapsed() >= Duration::from_millis(700 * TURN);
    assert!(!early || waited(), "its relay may still show it");
    let linked = proposes(&node, makes(&node, &[], Some(link)));
    assert!(takes(&node, &linked));
    until(|| takes(&node, &unlinked));
    assert!(waited());
    // By its own clock the place is open for eight tenths of one only.
    for (tenths, takes_it) in [(0, false), (8, true)] {
        lock(&node.making).waited(Duration::from_millis(100 * TURN * tenths));
        assert_eq!(takes(&node, &unlinked), takes_it, "{tenths}");
    }
    // Once the link was shown here none passes without it. A false one costs its sender.
    says(&node, Message::Place(place, Box::new(link))).unwrap();
    assert!(!takes(&node, &unlinked) && takes(&node, &linked));
    decides(&node, &linked);
    node.set.store(anchor() + 2 * PLACE, Relaxed);
    node.makes();
    assert!(says(&node, Message::Place(place + 1, Box::new([7; 64]))).is_err());
}

/// The proof by the first `signers` of the relays that a block nobody has is final next after the block `after`.
fn ahead(after: (u64, hash::Digest), signers: usize) -> Final {
    let mut proof = Final { after, block: [6; 64], round: 0, votes: vec![] };
    let signed = proof.signed();
    let vote = |relay: &keys::Identity| (keys::node_name(relay.key()), Box::new(relay.vote(&signed, [3; 32])));
    proof.votes = relays()[..signers].iter().map(vote).collect();
    proof.votes.sort_by_key(|(name, _)| *name);
    proof
}

#[test]
fn a_proof_leads_a_node_far_behind_only_if_relays_it_knows_signed_it() {
    let node = alone("behind", 3);
    let (from, after) = ("127.0.0.1:9".parse().unwrap(), (RELAYS_FROM + 20, [5; 64]));
    knows(&node);
    node.proves(&ahead(after, 2), from).unwrap();
    assert!(lock(&node.making).behind.is_none(), "half the coins");
    node.proves(&ahead(after, 3), from).unwrap();
    assert!(lock(&node.making).behind.is_some());
}

/// One of relays that are not known here may be good: the peer is asked for the proof this node's decision lacks. A
/// false signature is false for every node.
#[test]
fn a_proof_far_ahead_with_a_false_signature_costs_its_sender_and_one_of_too_few_known_relays_does_not() {
    let node = alone("far-forged", 3);
    knows(&node);
    let line = unread(&node);
    let (at, after) = ("127.0.0.1:9", (RELAYS_FROM + 144, [5; 64]));
    let sent = || lock(&line.waiting).messages.iter().filter_map(|bytes| Message::decode(bytes)).collect::<Vec<_>>();
    node.proves(&ahead(after, 2), at.parse().unwrap()).unwrap();
    assert_eq!(blamed(&node, at), 0);
    assert!(matches!(sent()[..], [Message::GetFinal(id)] if id == CHAIN[CHAIN.len() - 1].header.id()));

    let mut forged = ahead(after, 3);
    forged.votes[1].1[9] ^= 1;
    assert!(node.proves(&forged, at.parse().unwrap()).is_err());
    assert_eq!((blamed(&node, at), sent().len()), (FORGED, 1), "and it is asked nothing");
    assert!(lock(&node.making).behind.is_none());
}

/// Three of the four relays that the node knows signed the proof, and a false signature is of a fifth, whose bond came
/// later. The peer that brought it says no more, and another brings the way.
#[test]
fn a_false_signature_found_at_the_end_of_the_way_costs_who_brought_the_proof_and_not_who_brought_the_way() {
    let [there, node] = ["way-there", "way"].map(|name| alone(name, 3));
    let fifth = strangers().into_iter().next().unwrap();
    knows(&node);
    lock(&node.known).push((keys::node_name(fifth.key()), Box::new(*fifth.key())));
    let post = bonds(lock(&there.forks).state(), 30, &fifth);
    let way = (0..=turns::STOOD).map(|n| {
        there.set.fetch_add(PLACE, Relaxed);
        let b = makes(&there, &[&post][..usize::from(n == 0)], None);
        let id = proposes(&there, copy(&b));
        decides(&there, &id);
        b
    });
    let way: Vec<Block> = way.collect();
    let last = lock(&there.forks).last().cloned().unwrap();
    assert_eq!(last.voters.len(), 5);
    node.set.store(there.set.load(Relaxed), Relaxed);

    let (line, one, other) = (unread(&node), "192.0.2.1:9", "127.0.0.1:9");
    let signers: Vec<_> = relays().into_iter().take(3).chain([fifth]).collect();
    let mut forged = proof(last.at, [6; 64], &signers);
    let name = keys::node_name(signers[3].key());
    forged.votes.iter_mut().find(|(relay, _)| *relay == name).unwrap().1[9] ^= 1;
    node.proves(&forged, one.parse().unwrap()).unwrap();
    until(|| {
        node.makes();
        let asks = |bytes: &Vec<u8>| matches!(Message::decode(bytes), Some(Message::GetRan(id)) if id == last.at.1);
        lock(&line.waiting).messages.iter().any(asks)
    });
    says_at(other, &node, Message::Ran(way.iter().rev().map(|b| b.header.clone()).collect())).unwrap();
    for b in &way {
        assert_eq!((blamed(&node, one), blamed(&node, other)), (0, 0));
        proposes(&node, copy(b));
        node.catches_up();
    }
    assert_eq!(lock(&node.forks).last().unwrap().at, last.at);
    assert_eq!((blamed(&node, one), blamed(&node, other)), (FORGED, 0));
    assert!(lock(&node.making).behind.is_none() && !node.banned(other.parse().unwrap()));
    assert!(lock(&node.peers).iter().any(|(at, _)| *at == other.parse().unwrap()), "its link stands");
}

#[test]
fn a_node_far_behind_comes_to_the_final_block_though_the_peer_that_showed_it_brings_a_header_at_a_time() {
    slow("slow", 0);
}

#[test]
fn a_node_far_behind_comes_to_the_final_block_though_that_peer_brings_each_header_after_others_as_many_as_it_may() {
    slow("junk", peer::BATCH - 1);
}

/// The peer that shows a node the final block it is to come to brings the headers of the way one by one, each after so
/// many that are not of it.
fn slow(name: &str, others: usize) {
    let nodes = begun(name, 2);
    let two = [nodes[0].clone(), nodes[4].clone()];
    let [there, node] = &two;
    for node in &two {
        stands(node);
    }
    // Thirty blocks, a turn apart, before the first place of the draw is over.
    let mut way = vec![];
    for n in 1..=30 {
        for node in &two {
            node.set.store(anchor() + 2 + n * TURN, Relaxed);
        }
        let b = makes(there, &[], None);
        way.push(b.header.clone());
        let id = proposes(there, b);
        decides(there, &id);
    }
    let after = lock(&there.forks).last().unwrap().at;
    assert_eq!(after.0, RELAYS_FROM + 29);
    run(&two);
    until(|| two.iter().all(|node| lock(&node.voting).len() == 1));
    let from = "127.0.0.1:9".parse().unwrap();
    node.proves(&ahead(after, 3), from).unwrap();
    let (start, here) = (Instant::now(), || lock(&node.forks).last().unwrap().at == after);
    for header in way.into_iter().rev() {
        if here() {
            break;
        }
        let mut headers = vec![blank(0, [9; 64]).header; others];
        headers.push(header);
        says(node, Message::Ran(headers)).unwrap();
        thread::sleep(Duration::from_millis(900));
    }
    assert!(here() && start.elapsed() < Duration::from_secs(10), "{:?}", start.elapsed());
}

/// A payment of 7 to the wallet of the seed `[6; 32]`, told apart by `with`.
fn pays_wallet(node: &Test, with: u8) -> Tx {
    let mut tx = pays(node, with);
    let (rho, memo) = (note::rho(&tx.nullifiers[0], 0), [0; note::MEMO]);
    let paid = note::Note { value: 7, thing: note::Thing::NONE, rho, memo, lock: None };
    tx.outputs[0] = note::send(&paid, &keys::address(&[6; 32], 0), [with; 32]);
    tx
}

/// That wallet's view: a new one, or the one that `read` holds.
fn payee(read: Option<&[u8]>) -> wallet::Ledger {
    let viewer = wallet::Viewer::new(&[6; 32], 1);
    read.map_or_else(
        || wallet::Ledger::new(viewer.clone()),
        |read| wallet::Ledger::decode(viewer.clone(), read).unwrap(),
    )
}

/// What it shows as received.
fn received(ledger: &wallet::Ledger) -> u64 {
    ledger.notes.iter().map(|(coin, _)| coin.note.value).sum()
}

/// Has `ledger` follow the node at `to`, up to the height `until` if given, by the clock `now`: whether there is a view
/// to save, and how many headers it hashed.
fn follows(to: SocketAddr, ledger: &mut wallet::Ledger, until: Option<u64>, now: u64) -> (io::Result<bool>, u64) {
    follows_by((to, None), ledger, until, now)
}

/// The same of a wallet whose release names a block by its height and ID.
fn follows_by(
    (to, release): (SocketAddr, Option<(u64, hash::Digest)>),
    ledger: &mut wallet::Ledger,
    until: Option<u64>,
    now: u64,
) -> (io::Result<bool>, u64) {
    let (mut link, hashed) = (reader(to), AtomicU64::new(0));
    (link.until, link.finals, link.apart) = (until, Some(NAMED), 2);
    link.checkpoint = release.map(|(height, id)| (height, id, [0; 64]));
    let work = |_: &[u8; 32], _: &[u8]| {
        hashed.fetch_add(1, Relaxed);
        [0; 32]
    };
    let came = link.follow(ledger, || now, work).map(|view| view.is_some());
    (came, hashed.into_inner())
}

/// A wallet that is open as relays begin, and one that was closed before and comes back after: by the last final
/// block's proof both read on, hash no header for the relays' blocks, and show the payment.
#[test]
fn a_wallet_reads_on_across_the_height_and_shows_a_payment_in_a_block_of_the_relays() {
    let nodes = begun("wallet-across", 0);
    let (four, now) = (&nodes[..4], || nodes[0].now());
    let to = run(four)[0];
    until(|| at_least(four, RELAYS_FROM - 2));
    lists(&nodes[0], 4);
    let mut open = payee(None);
    follows(to, &mut open, Some(RELAYS_FROM - 5), now()).0.unwrap();
    assert_eq!(open.end.height, RELAYS_FROM - 4);
    let closed = open.encode();
    follows(to, &mut open, None, now()).0.unwrap();
    assert!(open.ran.as_ref().is_some_and(|ran| ran.number == RELAYS_FROM) && received(&open) == 0, "to the anchor");

    mines(&nodes[3], 1);
    let tx = pays_wallet(&nodes[1], 1);
    nodes[1].submit(Tx::decode(&tx.encode()).unwrap(), mempool::stamp(&tx)).unwrap();
    until(|| four.iter().all(|node| holds(node, &tx).is_some()));
    assert_eq!(holds(&nodes[0], &tx).unwrap().header.difficulty, 0);
    assert_eq!(reader(to).behind(&open).unwrap().map(|behind| behind > 0), Some(true));
    (open.sought, open.shown) = (vec![(u64::MAX, [9; 64])], vec![[8; 32]]);
    let (came, hashed) = follows(to, &mut open, None, now());
    assert!(came.unwrap() && hashed == 0 && received(&open) == 7);
    assert!(
        open.sought == [(u64::MAX, [9; 64])] && open.shown.contains(&[8; 32]),
        "what it looks for and what it was shown"
    );
    let coin = &open.notes[0].0;
    assert!(coin.height >= RELAYS_FROM - 1, "a step, which is one with the anchor's for so long: {}", coin.height);

    let mut back = payee(Some(&closed));
    let (came, hashed) = follows(to, &mut back, None, now());
    assert!(came.unwrap() && received(&back) == 7);
    assert_eq!(hashed, 0, "nor any of those mined before");
    // They come to the same view: read again until both read to one block.
    let views = std::cell::RefCell::new([open, back]);
    until(|| {
        let mut views = views.borrow_mut();
        for ledger in &mut *views {
            follows(to, ledger, None, now()).0.unwrap();
        }
        let [open, back] = &*views;
        open.end.id == back.end.id && open.encode() == back.encode()
    });
}

/// As long as no relay's block is final a view that has the last block before them stays at it: the mined ones that
/// come after are none of its own, and it is not dropped and read again for them.
#[test]
fn a_wallet_at_the_last_block_before_the_relays_own_waits_there_and_reads_nothing_again() {
    let node = alone_beside("wallet-waits", 3, 3);
    let (honest, mut ledger): (Alters, _) = (Arc::new(|_, answer| answer), payee(None));
    let (came, hashed) = follows(plays(&node, honest.clone()), &mut ledger, None, node.now());
    assert!(came.unwrap() && hashed >= RELAYS_FROM - 1, "{hashed} hashed");
    let view = ledger.encode();
    for _ in 0..2 {
        let (came, hashed) = follows(plays(&node, honest.clone()), &mut ledger, None, node.now());
        assert_eq!((came.unwrap(), hashed), (false, 0));
        assert!(*ledger.encode() == *view && ledger.end.id == CHAIN[CHAIN.len() - 1].header.id());
        ledger = payee(Some(&view));
    }
}

/// The first block that is final past that height may be a mined one, by a decision that began before it: the relays
/// were away as it came. No view has a way to it, neither one at the last block before the relays' own nor one from
/// earlier.
#[test]
fn a_wallet_waits_there_too_while_the_newest_final_block_is_by_an_earlier_decision() {
    let node = alone("wallet-early", 3);
    mines(&node, 1);
    let (views, mined) = (views(&node), lock(&node.forks).mined_tip().unwrap());
    // It names no final block, so it counts from no time at all and runs code, as one does an hour after the last.
    let forks = lock(&node.forks);
    assert_eq!((forks.header(&mined).unwrap().last, forks.state().tip()), ([0; 64], mined));
    drop(forks);
    for before in [2, 3] {
        let after = (RELAYS_FROM - before, CHAIN[CHAIN.len() - usize::try_from(before).unwrap()].header.id());
        for (view, below) in &views {
            let (mut ledger, shown) = (payee(Some(view)), gives(Some(proof(after, mined, &relays()[..3]))));
            let (came, hashed) = follows(plays(&node, shown), &mut ledger, None, node.now());
            assert_eq!((came.unwrap(), hashed), (false, *below), "{before} before");
            assert_eq!(ledger.end.id, CHAIN[CHAIN.len() - 1].header.id());
        }
    }
}

/// A check of a relay asks for the mined chain as far as the checker has it, and that goes on beside the relays'
/// blocks.
#[test]
fn a_check_reads_the_mined_blocks_beside_the_relays_own() {
    let node = alone_beside("check-beside", 3, 4);
    let forks = lock(&node.forks);
    let ids: Vec<_> = (0..forks.mined()).map(|height| forks.mined_at(height).unwrap()).collect();
    drop(forks);
    assert_eq!(ids.len() as u64, RELAYS_FROM + 4);
    let reads = |start: u64, deep: &[hash::Digest]| {
        let mut link = reader(plays(&node, Arc::new(|_, answer| answer)));
        link.finals = Some(NAMED);
        let (from, by) = ((ids[usize::try_from(start).unwrap()], start), Instant::now() + Duration::from_secs(60));
        let reading = check::Reading { from, deep, paying: false, by };
        check::read(&mut link, wallet::Viewer::new(&[8; 32], 1), reading, |_, _| [0; 32]).unwrap()
    };
    for start in [RELAYS_FROM - 3, RELAYS_FROM - 1, RELAYS_FROM + 1] {
        let deep = &ids[usize::try_from(start).unwrap() + 1..];
        assert!(reads(start, deep), "from {start}");
        assert!(!reads(start, &[deep, &[[9; 64]]].concat()), "from {start}, of a chain that ends too soon");
    }
}

/// What a node a test plays says to a question, given the answer of one that is honest.
type Alters = Arc<dyn Fn(&Message, Message) -> Message + Send + Sync>;

/// A node this test plays on what `node` knows, for one link: it lists all four relays and [`strangers`], and gives
/// each answer as `alters` leaves it.
fn plays(node: &Arc<Test>, alters: Alters) -> SocketAddr {
    let (listener, node) = (TcpListener::bind("127.0.0.1:0").unwrap(), node.clone());
    let at = listener.local_addr().unwrap();
    let listed = |relay: keys::Identity| Notice {
        key: Box::new(*relay.key()),
        bond: [0; 64],
        place: "127.0.0.1:1".parse().unwrap(),
        route: node.hop().1,
        time: node.now(),
        signature: Box::new([0; peer::AM_SIGNATURE]),
    };
    let notices: Vec<Notice> = relays().into_iter().chain(strangers()).map(listed).collect();
    thread::spawn(move || {
        let mut stream = listener.accept().unwrap().0;
        let (mut seal, mut open) = link::accept(&mut stream, [1; 32]).unwrap();
        let am = Message::Am(Box::new([0; peer::AM_KEY]), Box::new([0; peer::AM_SIGNATURE]), peer::PROTOCOL);
        seal.send(&mut stream, &am.encode()).unwrap();
        while let Ok(said) = open.receive(&mut stream) {
            let ask = Message::decode(&said).unwrap();
            let answer = match &ask {
                Message::GetRelays => Some(Message::Relays(notices.clone())),
                ask => peer::served(ask, &node.chain()),
            };
            let Some(answer) = answer.map(|answer| alters(&ask, answer)) else { continue };
            if seal.send(&mut stream, &answer.encode()).is_err() {
                return;
            }
        }
    });
    at
}

/// Four that are no relays.
fn strangers() -> [keys::Identity; 4] {
    [31, 32, 33, 34].map(|seed| keys::Identity::new([seed; 32]))
}

/// The proof that `block` is final next after `after`, signed by `by`.
fn proof(after: (u64, hash::Digest), block: hash::Digest, by: &[keys::Identity]) -> Final {
    let mut proof = Final { after, block, round: 0, votes: vec![] };
    let signed = proof.signed();
    let vote = |relay: &keys::Identity| (keys::node_name(relay.key()), Box::new(relay.vote(&signed, [3; 32])));
    proof.votes = by.iter().map(vote).collect();
    proof.votes.sort_by_key(|(name, _)| *name);
    proof
}

/// Answers as an honest node does, but shows `proof` as that of its newest final block, or that it has none.
fn gives(proof: Option<Final>) -> Alters {
    Arc::new(move |ask, answer| match (ask, &proof) {
        (Message::GetNewest, Some(proof)) => Message::Final(Box::new(proof.clone())),
        (Message::GetNewest, None) => Message::Missing([0; 64]),
        _ => answer,
    })
}

/// A wallet reads to the final block it is shown, an older one than there is included, and goes on from it by the next.
/// A mined block that carries a payment while the relays are away is in no view until it is final or one after it is,
/// and then in one that ended in a relay's block before it as in one from before them all.
#[test]
fn a_wallet_goes_on_from_an_older_final_block_and_through_a_mined_one_that_carries_a_payment() {
    let node = alone("wallet-older", 3);
    let shows = |after, id| proof(after, id, &relays()[..3]);
    let reads = |ledger: &mut wallet::Ledger, alters: Alters| {
        let (came, hashed) = follows(plays(&node, alters), ledger, None, node.now());
        assert_eq!(hashed, 0);
        (came.unwrap(), ledger.end.id, received(ledger))
    };
    let mut closed = payee(None);
    follows(plays(&node, gives(None)), &mut closed, Some(RELAYS_FROM - 5), node.now()).0.unwrap();
    let mut open = payee(Some(&closed.encode()));
    let anchor = (RELAYS_FROM - 1, CHAIN[CHAIN.len() - 1].header.id());
    let first = (RELAYS_FROM, proposes(&node, makes(&node, &[&pays_wallet(&node, 1)], None)));
    // By its proof: a mined block names no other.
    let proof = shows(anchor, first.1).encode();
    let marked = lock(&node.forks).finish(&first.1, &proof, finals::BACK, node.now(), |_| true);
    assert!(matches!(marked, Ok(forks::Finished::Final(_))));
    decides(&node, &first.1);

    node.set.store(self::anchor() + 4 + turns::ALONE, Relaxed);
    let second = pays_wallet(&node, 2);
    told(&node, &second);
    mines(&node, 1);
    open.sent.push(wallet::Sent::of(&second, open.end.height));
    let mined = (RELAYS_FROM + 1, lock(&node.forks).state().tip());
    let block = lock(&node.forks).light(&mined.1).unwrap();
    assert_eq!((block.header.difficulty > 0, block.txs.len()), (true, 1), "it is mined, and carries the payment");
    for came in [true, false] {
        assert_eq!(reads(&mut open, gives(Some(shows(anchor, first.1)))), (came, first.1, 7), "it is not final");
        assert!(!open.unsent(&second.nullifiers[0]), "whoever sent it does not spend its notes again");
    }

    decides(&node, &mined.1);
    let last = proposes(&node, makes(&node, &[&pays_wallet(&node, 3)], None));
    decides(&node, &last);
    let (older, newest) = (shows(first, mined.1), shows(mined, last));
    assert_eq!(reads(&mut open, gives(Some(older.clone()))), (true, mined.1, 14));
    assert!(open.sent.is_empty(), "it is mined");
    let behind = |proof: &Final| reader(plays(&node, gives(Some(proof.clone())))).behind(&open).unwrap();
    assert_eq!((behind(&older), behind(&newest)), (Some(0), Some(1)));
    assert_eq!(reads(&mut open, gives(Some(newest.clone()))), (true, last, 21));
    // A node whose last is a block before has nothing new for it, and one far back is behind.
    assert_eq!(reads(&mut open, gives(Some(older))), (false, last, 21));
    let far = gives(Some(shows((RELAYS_FROM - 40, [1; 64]), [2; 64])));
    let came = follows(plays(&node, far), &mut open, None, node.now()).0;
    assert_eq!((came.map_err(|e| e.kind()), open.end.id), (Err(ErrorKind::WouldBlock), last));
    // And what becomes final while a reading crosses the height is read by it too.
    let (asked, first) = (AtomicU64::new(0), shows(anchor, first.1));
    let later: Alters = Arc::new(move |ask, answer| match ask {
        Message::GetNewest if asked.fetch_add(1, Relaxed) == 0 => Message::Final(Box::new(first.clone())),
        Message::GetNewest => Message::Final(Box::new(newest.clone())),
        _ => answer,
    });
    assert_eq!(reads(&mut closed, later), (true, last, 21));
    assert!(*open.encode() == *closed.encode());
}

/// The views of that wallet at the last block before the relays' own and four blocks earlier, each with the headers it
/// has yet to hash up to there.
fn views(node: &Arc<Test>) -> [(Vec<u8>, u64); 2] {
    let mut read = payee(None);
    follows(plays(node, Arc::new(|_, answer| answer)), &mut read, Some(RELAYS_FROM - 5), node.now()).0.unwrap();
    let closed = read.encode();
    for block in &CHAIN[usize::try_from(read.end.height).unwrap()..] {
        assert!(read.add(Block::decode(&block.encode()).unwrap(), node.now(), |_, _| [0; 32]));
    }
    [(read.encode().to_vec(), 0), (closed.to_vec(), 4)]
}

/// Has none of `views` take anything of the relays' blocks from a node that answers as `alters` has it.
#[track_caller]
fn refused(node: &Arc<Test>, views: &[(Vec<u8>, u64)], alters: &Alters, what: &str) {
    for (view, below) in views {
        let mut ledger = payee(Some(view));
        let (came, hashed) = follows(plays(node, alters.clone()), &mut ledger, None, node.now());
        assert_eq!(received(&ledger), 0, "{what}");
        assert!(!came.is_err_and(|e| e.kind() == ErrorKind::InvalidData), "read again from the first block: {what}");
        // Those mined before were hashed, all of them, and the view can go on from the last by another node.
        assert_eq!((ledger.end.id, hashed), (CHAIN[CHAIN.len() - 1].header.id(), *below), "{what}");
    }
}

/// The relays that vote may be others by the time of a final block than those the wallet knew at its last one. Then it
/// takes a proof only if it is enough by those too, the list of the block's own decision.
#[test]
fn a_wallet_takes_no_final_block_that_enough_of_the_relays_it_knew_signed_but_not_of_those_of_its_decision() {
    let node = alone("wallet-lists", 3);
    // Makes the next relays' block final, a place later, and gives what it comes after and its ID.
    let adds = |txs: &[&Tx]| {
        node.set.fetch_add(PLACE, Relaxed);
        let after = lock(&node.forks).last().unwrap().at;
        let id = proposes(&node, makes(&node, txs, None));
        decides(&node, &id);
        (after, id)
    };
    // Four more post bonds as large as those of the first four, and vote `turns::STOOD` places later.
    for (n, relay) in (30..).step_by(2).zip(strangers()) {
        let post = bonds(lock(&node.forks).state(), n, &relay);
        adds(&[&post]);
    }
    let voters = || lock(&node.forks).last().unwrap().voters.len();
    assert_eq!(voters(), 4);
    for _ in 0..turns::STOOD {
        adds(&[]);
    }
    assert_eq!(voters(), 8);
    let (after, id) = adds(&[&pays_wallet(&node, 1)]);

    let views = views(&node);
    let by = |signers: &[keys::Identity]| gives(Some(proof(after, id, signers)));
    refused(&node, &views, &by(&relays()[..3]), "three of the four it knew, of eight that vote");
    let both: Vec<_> = relays().into_iter().take(3).chain(strangers().into_iter().take(3)).collect();
    for (view, _) in &views {
        let mut ledger = payee(Some(view));
        let came = follows(plays(&node, by(&both)), &mut ledger, None, node.now()).0;
        assert_eq!((came.unwrap(), ledger.end.id, received(&ledger)), (true, id, 7), "enough of either list");
    }
}

/// The relays' word on what follows a view's last block is good for `money::HELD` targets by the wallet's clock and for
/// as many steps: after that those that left have nothing to lose by signing another chain.
#[test]
fn a_wallet_takes_no_final_block_once_the_word_of_the_relays_it_knows_is_too_old() {
    let node = alone("wallet-late", 3);
    let anchor = (RELAYS_FROM - 1, CHAIN[CHAIN.len() - 1].header.id());
    let signed = |block: &Block| proof(anchor, block.header.id(), &relays()[..3]);
    let early = makes(&node, &[&pays_wallet(&node, 1)], None);
    let after = self::anchor() + (money::HELD + 2) * chain::TARGET;
    node.set.store(after, Relaxed);
    let late = makes(&node, &[&pays_wallet(&node, 2)], None);
    let views = views(&node);
    let gives = |block: &Block| -> Alters {
        let (signed, block) = (signed(block), copy(block));
        Arc::new(move |ask, answer| match ask {
            Message::GetNewest => Message::Final(Box::new(signed.clone())),
            Message::GetRan(_) => Message::Ran(vec![block.header.clone()]),
            Message::GetBody(of) if *of == block.header.id() => Message::Body(Box::new(copy(&block))),
            _ => answer,
        })
    };
    refused(&node, &views, &gives(&early), "by the clock");
    let says = |view: &[u8], alters: Alters| {
        follows(plays(&node, alters), &mut payee(Some(view)), None, node.now()).0.map_err(|e| e.to_string())
    };
    for (view, _) in &views {
        assert_eq!(says(view, gives(&early)), Err(wallet::AWAY.into()));
    }
    // Neither of a node with nothing later nor of one that is behind, however long ago the view's last block was.
    assert!(says(&views[0].0, self::gives(None)).is_ok());
    node.set.store(self::anchor() + money::HELD * chain::TARGET, Relaxed);
    assert_eq!(says(&views[0].0, gives(&early)), Ok(true), "just within");
    node.set.store(self::anchor() + 3, Relaxed);
    refused(&node, &views, &gives(&late), "by the steps since, whatever the clock says");
    for (view, _) in &views {
        let mut ledger = payee(Some(view));
        let (came, hashed) = follows(plays(&node, gives(&early)), &mut ledger, None, node.now());
        assert!(came.unwrap() && hashed == 0, "nor is a header hashed under a final block that relays made");
        assert_eq!(received(&ledger), 7, "in time");
    }
}

/// The miner's wallet pays 7 to that of [`payee`] with a note of its own, as `wallet pay` does, and lists it as sent.
fn pays_own(payer: &mut wallet::Ledger, with: u8) -> Tx {
    let (coins, fee) = wallet::choose(payer.free(), 1, 7, 0, payer.scale()).unwrap();
    let (anchor, height) = (payer.anchor_of(coins[0].0.pool), payer.end.height);
    let to = [(keys::address(&[6; 32], 0), 7, [0; note::MEMO])];
    let pay = wallet::Payment { coins: &coins, to: &to, fee, ..wallet::Payment::default() };
    let (tx, _) = wallet::spend(&[9; 32], pay, anchor, height, [with; 32]).unwrap();
    let paid = wallet::Paid::sent(tx.nullifiers[0], to[0].0.owner, (7, fee, height), to[0].2);
    payer.paid.push(wallet::Paid { id: Some(tx.id()), ..paid });
    payer.sent.push(wallet::Sent::of(&tx, height));
    Tx { proof: vec![with], ..tx }
}

/// A node with four final blocks of relays, a payment to the wallet of [`payee`] in each: two soon after the anchor,
/// and two so long after that the relays' word on those before is good for nothing any more. The last has a payment
/// made before the wait, whose root no block takes after it, as its wallet makes it anew. Returns their numbers and
/// IDs.
fn long_ran(name: &str) -> (Arc<Test>, Vec<(u64, hash::Digest)>) {
    let node = alone(name, 3);
    knows(&node);
    let (soon, late) = (chain::TARGET + 3, (money::HELD + 5) * chain::TARGET);
    let runs = |since: u64, tx: &Tx| {
        let number = lock(&node.forks).state().blocks();
        node.set.store(anchor() + since, Relaxed);
        let block = makes(&node, &[tx], None);
        assert_eq!(block.txs.len(), 1, "the payment in block {number}");
        let id = proposes(&node, block);
        decides(&node, &id);
        (number, id)
    };
    let another = |since: u64| runs(since, &pays_wallet(&node, u8::try_from(since % 200).unwrap()));
    let mut blocks = vec![another(soon), another(soon + TURN)];

    // This payment finds no relay for as long as the wait is.
    let mut payer = followed(&node);
    let lapsed = pays_own(&mut payer, 60);
    let takes = |tx: &Tx| lock(&node.forks).state().still_admits(tx);
    let has = |payer: &wallet::Ledger| payer.free().any(|(coin, _)| coin.nullifier == lapsed.nullifiers[0]);
    assert!(takes(&lapsed).is_ok() && !has(&payer));
    blocks.push(another(late));
    // The first step after the second block brought the last mined reward into the pool, which has another root since,
    // and a block so long after lets go of the roots from before that. By the same block the wallet knows that none can
    // take the payment, has the note back and pays with it again.
    assert_eq!(takes(&lapsed), Err(state::Reject::Anchor));
    let block = lock(&node.forks).block(&blocks[2].1).unwrap();
    payer.runs(block, vec![]).unwrap();
    assert!(payer.sent.is_empty() && has(&payer) && !payer.waits(&payer.paid[0]));
    let anew = pays_own(&mut payer, 61);
    assert!(anew.nullifiers[0] == lapsed.nullifiers[0] && anew.anchor != lapsed.anchor);
    blocks.push(runs(late + TURN, &anew));
    // That one is in a block once, and the first in none, nor can it come into one.
    let held = |tx: &Tx| {
        let forks = lock(&node.forks);
        let all = (0..).map_while(|number| forks.at(number)).flat_map(|id| forks.light(&id).unwrap().txs);
        all.filter(|held| held.id() == tx.id()).count()
    };
    assert_eq!((held(&anew), held(&lapsed)), (1, 0));
    assert!(takes(&lapsed).is_err());
    // The wallet's list says so too.
    let block = lock(&node.forks).block(&blocks[3].1).unwrap();
    payer.runs(block, vec![]).unwrap();
    let listed: Vec<_> = payer.paid.iter().map(|paid| (paid.mined.is_some(), payer.waits(paid))).collect();
    assert_eq!(listed, [(false, false), (true, false)]);
    (node, blocks)
}

/// What the release that names the block `named` of `node` carries: its step and ID.
fn release(node: &Test, named: (u64, hash::Digest)) -> (u64, hash::Digest) {
    (lock(&node.forks).step(&named.1).unwrap(), named.1)
}

/// A new wallet, one that begins at the state the release carries, one closed before relays made the blocks and one
/// that read a few of theirs reach the release's block and go on by votes, all but the first two after longer than the
/// relays' word holds.
#[test]
fn a_wallet_goes_by_a_release_s_block_of_the_relays_and_on_by_votes_however_long_it_was_away() {
    let (node, blocks) = long_ran("release-wallet");
    let shows = |at: usize| gives(Some(proof(blocks[at - 1], blocks[at].1, &relays()[..3])));
    // A release is made at the last final block but one.
    let link = || Ok(reader(plays(&node, shows(3))));
    let (viewer, clock) = (wallet::Viewer::new(&[9; 32], 1), || node.now());
    let (there, tip, state) = wallet::checkpoint(link, &viewer, clock, |_, _| [0; 32]).unwrap();
    let named = release(&node, blocks[2]);
    assert_eq!((there.last_height(), there.end.id), named);
    assert!(tip >= there.end.total && *state == *there.chained().encode());
    let unsigned = || Ok(reader(plays(&node, gives(Some(proof(blocks[2], blocks[3].1, &relays()[..2]))))));
    assert!(wallet::checkpoint(unsigned, &viewer, clock, |_, _| [0; 32]).is_err(), "half the coins");

    let mut whole = None;
    let mut goes = |mut ledger: wallet::Ledger, paid: u64, what: &str| {
        let (came, hashed) = follows_by((plays(&node, shows(3)), Some(named)), &mut ledger, None, node.now());
        assert!(came.unwrap() && hashed == 0, "{what}");
        assert_eq!((ledger.end.id, received(&ledger)), (blocks[3].1, paid), "{what}");
        let chained = ledger.chained().encode();
        assert!(*whole.get_or_insert_with(|| chained.clone()) == chained, "{what}");
    };
    goes(payee(None), 28, "a new one from the first block");
    let hashed = hash::hash(hash::Tag::Checkpoint, &[&state]);
    let viewer = wallet::Viewer::new(&[6; 32], 1);
    let born = wallet::Ledger::from_state(viewer, Some(named.0), Some((named.0, named.1, hashed)), &state).unwrap();
    goes(born, 7, "a new one from the state");
    let [(open, _), (closed, _)] = views(&node);
    goes(payee(Some(&open)), 28, "one at the last block before the relays' own");
    goes(payee(Some(&closed)), 28, "one closed before that");
    let mut few = payee(Some(&open));
    let then = anchor() + chain::TARGET + 3 + TURN;
    assert!(follows(plays(&node, shows(1)), &mut few, None, then).0.unwrap());
    assert_eq!((few.end.id, received(&few)), (blocks[1].1, 14));
    let few = few.encode();
    goes(payee(Some(&few)), 28, "one that read two of theirs");

    // Without the release's block it says what it is; and at a node that lacks the block it stays as it is.
    let mut ledger = payee(Some(&few));
    let (came, _) = follows(plays(&node, shows(3)), &mut ledger, None, node.now());
    assert_eq!(came.unwrap_err().to_string(), wallet::AWAY);
    let elsewhere = Some((named.0, [5; 64]));
    let (came, _) = follows_by((plays(&node, shows(3)), elsewhere), &mut ledger, None, node.now());
    assert!(came.is_err_and(|e| e.kind() == ErrorKind::WouldBlock) && *ledger.encode() == *few);
    // One past the release's block has nothing to do with it.
    let first = Some(release(&node, blocks[0]));
    assert!(follows_by((plays(&node, shows(1)), first), &mut ledger, None, then).0.is_ok_and(|came| !came));
}

/// A node that went to the release's block has no proof of it. What it mines once nothing was final for long stands on
/// that block all the same, and the payment in it runs.
#[test]
fn a_block_mined_after_one_that_only_the_release_shows_final_stands_on_it_and_its_payment_runs() {
    let node = alone("release-alone", 3);
    let first = proposes(&node, makes(&node, &[&pays(&node, 1)], None));
    decides(&node, &first);
    assert_eq!(lock(&node.forks).last().unwrap().proof, Vec::<u8>::new());
    node.set.store(anchor() + 4 + turns::ALONE, Relaxed);
    let tx = pays(&node, 2);
    told(&node, &tx);
    mines(&node, 1);
    let forks = lock(&node.forks);
    let tip = forks.state().tip();
    let block = forks.light(&tip).unwrap();
    assert_eq!((block.header.difficulty > 0, forks.number(&tip)), (true, Some(RELAYS_FROM + 1)));
    assert!(block.header.last == first && block.txs.iter().map(Tx::id).eq([tx.id()]));
}

/// On a heavier chain than the release's a node comes as far as the step of that one's block, though relays it knows
/// vote on, and no further. A peer on the release's chain does not lead it over: another block is final here.
#[test]
fn a_node_on_a_heavier_chain_than_the_release_s_goes_no_further_than_that_one_s_step() {
    let (there, blocks) = long_ran("heavier-there");
    let (step, id) = release(&there, blocks[1]);
    let left = CHAIN.len() - 10;
    let node = opened("heavier", &CHAIN[..left], |_| true, |node| starts(node, None, 0));
    node.set.store(CHAIN[left - 1].header.time, Relaxed);
    mines(&node, 10);
    let work = |node: &Test, id: &hash::Digest| lock(&node.forks).end(id).unwrap().total;
    let (tip, theirs) = (lock(&node.forks).state().tip(), CHAIN[CHAIN.len() - 1].header.id());
    assert!(work(&node, &tip) > work(&there, &theirs));
    knows(&node);
    decides(&node, &tip);
    lock(&node.forks).names(Some((step, id)));

    let begun = lock(&node.forks).header(&tip).unwrap().time;
    let last = || lock(&node.forks).last().unwrap().at.1;
    let votes_for = |since| {
        node.set.store(begun + since, Relaxed);
        let after = lock(&node.votes).after();
        let next = proposes(&node, makes(&node, &[], None));
        node.proves(&proof(after, next, &relays()[..3]), "127.0.0.1:9".parse().unwrap()).unwrap();
        next
    };
    let of_the_step = votes_for(chain::TARGET);
    assert_eq!((last(), lock(&node.forks).step(&of_the_step)), (of_the_step, Some(step)));
    assert!(!node.strays() && node.holds_checkpoint());
    let later = votes_for(2 * chain::TARGET);
    assert!(node.strays() && node.strayed.load(Relaxed) && !node.holds_checkpoint());
    assert!(!lock(&node.forks).good(&later), "no relay here votes for it");

    // It says too that no way leads to the release's block, and stays.
    run(&[there, node.clone()]);
    until(|| node.lacked.load(Relaxed));
    let tip = lock(&node.forks).state().tip();
    assert_eq!((last(), tip), (of_the_step, of_the_step));
}

/// One whose chain is past the release's block already, though no block since is final, goes over to the release's.
#[test]
fn a_node_past_the_release_s_block_without_it_goes_over_to_that_one_s_chain() {
    let (there, blocks) = long_ran("past-there");
    let named = release(&there, blocks[1]);
    let node = alone("past", 0);
    knows(&node);
    node.set.store(there.set.load(Relaxed), Relaxed);
    mines(&node, 1);
    let tip = lock(&node.forks).state().tip();
    assert!(lock(&node.forks).step(&tip).unwrap() > named.0, "mined with payments again after so long");
    lock(&node.forks).names(Some(named));
    assert!(node.strays() && !node.holds_checkpoint());
    run(&[there, node.clone()]);
    until(|| lock(&node.forks).last().unwrap().at == blocks[1]);
    assert!(!node.strays() && node.holds_checkpoint());
}

/// A view that a chain beside the release's led to its own final block is of no use: it is read again from the first.
#[test]
fn a_wallet_that_is_on_another_chain_than_the_release_s_block_says_so() {
    let (node, blocks) = long_ran("release-other");
    let other = alone("release-beside", 5);
    let beside = proposes(&other, makes(&other, &[&pays_wallet(&other, 9)], None));
    decides(&other, &beside);
    let mut ledger = payee(Some(&views(&other)[0].0));
    let anchor = (RELAYS_FROM - 1, CHAIN[CHAIN.len() - 1].header.id());
    let shows = gives(Some(proof(anchor, beside, &relays()[..3])));
    assert!(follows(plays(&other, shows), &mut ledger, None, other.now()).0.unwrap());
    let shows = gives(Some(proof(blocks[2], blocks[3].1, &relays()[..3])));
    let named = Some(release(&node, blocks[2]));
    let (came, _) = follows_by((plays(&node, shows), named), &mut ledger, None, node.now());
    assert_eq!(came.unwrap_err().kind(), ErrorKind::InvalidData);
}

/// Its last final block is too old for any vote. It takes no proof until it came to the block its release names, and
/// then the next.
#[test]
fn a_node_goes_to_a_release_s_block_of_the_relays_and_on_by_votes_however_long_it_was_away() {
    let (there, blocks) = long_ran("release-there");
    // Proven here, for whoever asks what came after the release's.
    let last = proof(blocks[2], blocks[3].1, &relays()[..3]);
    let named = release(&there, blocks[2]);
    let clock = there.set.load(Relaxed);
    let opens = |name: &str, release| {
        let make = |node| {
            let node = starts(node, None, 0);
            lock(&node.forks).names(release);
            node
        };
        let node = opened(name, &CHAIN, |_| true, make);
        node.set.store(clock, Relaxed);
        knows(&node);
        decides(&node, &CHAIN[CHAIN.len() - 1].header.id());
        node
    };
    let [node, without] = [("release-node", Some(named)), ("release-without", None)].map(|(name, of)| opens(name, of));
    assert!(node.holds_checkpoint(), "it is not there yet");
    let from = "127.0.0.1:9".parse().unwrap();
    for node in [&node, &without] {
        node.proves(&last, from).unwrap();
        assert!(lock(&node.making).behind.is_none(), "a proof leads nowhere from so far back");
    }
    run(&[there, node.clone(), without.clone()]);
    until(|| lock(&node.forks).last().unwrap().at == blocks[2]);
    assert!(node.holds_checkpoint());
    // What a peer that has the next proof brings then.
    let peer = node.voters()[0];
    until(|| {
        node.proves(&last, peer).unwrap();
        node.wants(peer);
        lock(&node.forks).last().unwrap().at == blocks[3]
    });
    without.catches_up();
    assert!(lock(&without.making).behind.is_none());
    assert_eq!(lock(&without.forks).last().unwrap().at.0, RELAYS_FROM - 1, "without one it stays");
    // The first is from long before the node came: it has that without the proof of its payment.
    let forks = lock(&node.forks);
    assert!(forks.block(&blocks[0].1).is_none() && forks.light(&blocks[0].1).unwrap().txs.len() == 1);
    assert!(forks.block(&blocks[3].1).is_some(), "but not the last");
}

/// A new node has no final block but the one that names the first decision, long before relays make the blocks and too
/// old to go on from by votes. It reads the mined blocks from the first on, goes to the release's block and then on by
/// votes, and the mined blocks that name a later final one come in last.
#[test]
fn a_new_node_reads_from_the_first_block_and_goes_by_a_release_s_block_of_the_relays_on_to_votes() {
    let (there, blocks) = long_ran("new-there");
    mines(&there, 1);
    let (next, named) = (proof(blocks[2], blocks[3].1, &relays()[..3]), release(&there, blocks[2]));
    let opens = |name: &str, known: &[Block], release| {
        let make = |node| {
            let node = starts(node, None, 0);
            lock(&node.forks).names(release);
            node
        };
        let node = opened(name, known, |_| true, make);
        node.set.store(there.set.load(Relaxed), Relaxed);
        knows(&node);
        node
    };
    // From one that has the mined blocks before the relays' own and no more.
    let (early, node) = (opens("new-early", &CHAIN, None), opens("new-node", &[], Some(named)));
    run(&[early, node.clone()]);
    let final_at = |node: &Test| lock(&node.forks).last().map(|last| last.at);
    let first = finals::FROM - finals::BACK;
    let first = (first, CHAIN[usize::try_from(first).unwrap()].header.id());
    until(|| lock(&node.forks).mined() == RELAYS_FROM && final_at(&node) == Some(first));

    links(&node, run(std::slice::from_ref(&there))[0]);
    until(|| final_at(&node) == Some(blocks[2]));
    // What a peer that has the next proof brings then.
    until(|| {
        for peer in node.voters() {
            node.proves(&next, peer).unwrap();
            node.wants(peer);
        }
        final_at(&node) == Some(blocks[3])
    });
    mines(&there, 1);
    let ends = |node: &Test| {
        let forks = lock(&node.forks);
        (forks.mined(), forks.mined_tip(), forks.state().root())
    };
    until(|| ends(&node) == ends(&there));
    assert_eq!(ends(&node).0, RELAYS_FROM + 2);
}

/// A node can make up mined blocks for nothing, since no work of theirs is checked past the last block before the
/// relays' own. A wallet goes through no more of them than one relay's block brings in, and for a final one that is
/// mined itself no further than its height, which each brings it nearer to; it asks for none of them.
#[test]
fn a_wallet_goes_through_no_more_mined_blocks_than_one_brings_in() {
    let node = alone("wallet-many", 3);
    let (views, last) = (views(&node), &CHAIN[CHAIN.len() - 1].header);
    let made_up = |rise: u64| {
        let mut mined = vec![last.clone()];
        for n in 0..2 * turns::TAKEN as u64 {
            let (prev, time) = (mined[mined.len() - 1].id(), last.time + turns::MINED);
            mined.push(Header { height: RELAYS_FROM + rise * n, prev, time, last: last.id(), ..last.clone() });
        }
        mined
    };
    let (rising, flat) = (made_up(1), made_up(0));
    let own = Header { last: rising[turns::TAKEN + 1].id(), ..makes(&node, &[], None).header };
    let beside = |mined: &[Header]| Header { nonce: 7, ..mined[1].clone() };
    let cases = [
        (own, &rising, "under a relay's block"),
        (beside(&rising), &rising, "for a mined one that is not among them"),
        (beside(&flat), &flat, "for one whose height all of them have"),
    ];
    for (shown, mined, what) in cases {
        let (signed, asked) =
            (proof((last.height, last.id()), shown.id(), &relays()[..3]), Arc::new(AtomicU64::new(0)));
        let (counts, mined) = (asked.clone(), mined.clone());
        let ids: BTreeSet<_> = mined[1..].iter().map(Header::id).collect();
        let swaps: Alters = Arc::new(move |ask, answer| match ask {
            Message::GetNewest => Message::Final(Box::new(signed.clone())),
            Message::GetRan(_) => Message::Ran(vec![shown.clone()]),
            Message::GetHeaders(of) if of[..] == [mined[0].id()] => Message::Headers(mined[1..].to_vec()),
            Message::GetHeaders(of) if ids.contains(&of[0]) => {
                counts.fetch_add(1, Relaxed);
                Message::Headers(vec![])
            }
            Message::GetBody(of) if ids.contains(of) => {
                counts.fetch_add(1, Relaxed);
                Message::Missing(*of)
            }
            _ => answer,
        });
        refused(&node, &views, &swaps, what);
        assert_eq!(asked.load(Relaxed), 0, "{what}");
    }
}

/// A payment in a relay's block shows in no wallet, neither one at the last block before them nor one that was closed
/// earlier, unless the relays of the course signed that very block; and then in both.
#[test]
fn a_wallet_shows_no_payment_of_a_relays_block_that_the_course_s_relays_did_not_sign() {
    let node = alone("wallet-refuses", 3);
    let anchor = (RELAYS_FROM - 1, CHAIN[CHAIN.len() - 1].header.id());
    let block = makes(&node, &[&pays_wallet(&node, 1)], None);
    // Another on the same final one, with a payment too, which nobody signed.
    let other = makes(&node, &[&pays_wallet(&node, 2)], None);
    let id = proposes(&node, block);
    decides(&node, &id);
    let views = views(&node);
    let refused = |alters: Alters, what: &str| refused(&node, &views, &alters, what);
    refused(gives(None), "no proof");
    refused(gives(Some(proof(anchor, id, &strangers()))), "by others");
    refused(gives(Some(proof(anchor, id, &relays()[..2]))), "half the coins");
    let mut forged = proof(anchor, id, &relays()[..3]);
    forged.votes[1].1[9] ^= 1;
    refused(gives(Some(forged)), "a signature that is not its relay's");
    refused(gives(Some(proof((anchor.0, [9; 64]), id, &relays()[..3]))), "of a decision that is not on the way");
    // The other block in the place of the one they signed.
    let (signed, shown) = (proof(anchor, id, &relays()[..3]), other.header.clone());
    let body = other.encode();
    let swaps: Alters = Arc::new(move |ask, answer| match ask {
        Message::GetNewest => Message::Final(Box::new(signed.clone())),
        Message::GetRan(_) => Message::Ran(vec![shown.clone()]),
        Message::GetBody(of) if *of == id => Message::Body(Box::new(Block::decode(&body).unwrap())),
        _ => answer,
    });
    refused(swaps, "another block than the one signed");
    // And its body alone.
    let (signed, body) = (proof(anchor, id, &relays()[..3]), other.encode());
    let swaps: Alters = Arc::new(move |ask, answer| match ask {
        Message::GetNewest => Message::Final(Box::new(signed.clone())),
        Message::GetBody(of) if *of == id => Message::Body(Box::new(Block::decode(&body).unwrap())),
        _ => answer,
    });
    refused(swaps, "another body");
    // A last one that they signed, over more than its number says there are: read no further than those.
    let mut line = vec![other.header.clone()];
    for _ in 0..40 {
        line.push(Header { prev: line[line.len() - 1].id(), ..other.header.clone() });
    }
    let (signed, asked) = (proof(anchor, line[40].id(), &relays()[..3]), Arc::new(AtomicU64::new(0)));
    let counts = asked.clone();
    let swaps: Alters = Arc::new(move |ask, answer| match ask {
        Message::GetNewest => Message::Final(Box::new(signed.clone())),
        Message::GetRan(id) => {
            counts.fetch_add(1, Relaxed);
            Message::Ran(line.iter().filter(|header| header.id() == *id).cloned().collect())
        }
        _ => answer,
    });
    refused(swaps, "more than there are");
    assert!(asked.load(Relaxed) <= 6, "{asked:?}");
    // One of a time no clock comes to, under a last one whose time is good, that they signed: the last of a part of its
    // own too, for a wallet here reads two headers at once. No block is asked for.
    for above in [1, 2] {
        let mut way = vec![Block { header: Header { time: u64::MAX / 2, ..other.header.clone() }, ..copy(&other) }];
        for _ in 0..above {
            let under = &way[0].header;
            let header = Header { prev: under.id(), nonce: under.nonce + 1, ..other.header.clone() };
            way.insert(0, Block { header, ..copy(&other) });
        }
        let after = (anchor.0 + above, way[1].header.id());
        let (signed, asked) = (proof(after, way[0].header.id(), &relays()[..3]), Arc::new(AtomicU64::new(0)));
        let counts = asked.clone();
        let swaps: Alters = Arc::new(move |ask, answer| match ask {
            Message::GetNewest => Message::Final(Box::new(signed.clone())),
            Message::GetRan(_) => Message::Ran(way.iter().map(|block| block.header.clone()).collect()),
            Message::GetBody(of) if way.iter().any(|block| block.header.id() == *of) => {
                counts.fetch_add(1, Relaxed);
                Message::Body(Box::new(copy(way.iter().find(|block| block.header.id() == *of).unwrap())))
            }
            _ => answer,
        });
        refused(swaps, "a step that never comes");
        assert_eq!(asked.load(Relaxed), 0, "{above} above it");
    }

    for (view, _) in &views {
        let (mut ledger, good) = (payee(Some(view)), gives(Some(proof(anchor, id, &relays()[..3]))));
        let (came, hashed) = follows(plays(&node, good), &mut ledger, None, node.now());
        assert!(came.unwrap() && hashed == 0 && received(&ledger) == 7);
    }
}

/// The bytes this program has written, as the system counts them: into files alone, while no node of it has a link.
fn written() -> u64 {
    if cfg!(windows) {
        let id = std::process::id();
        let ask = format!("(Get-CimInstance Win32_Process -Filter 'ProcessId={id}').WriteTransferCount");
        let said = std::process::Command::new("powershell").args(["-NoProfile", "-Command", &ask]).output().unwrap();
        return String::from_utf8(said.stdout).unwrap().trim().parse().unwrap();
    }
    let counts = std::fs::read_to_string("/proc/self/io").unwrap();
    counts.lines().find_map(|line| line.strip_prefix("wchar: ")).unwrap().parse().unwrap()
}

/// The bytes of the files in `dir` and in the folders there.
fn size(dir: &std::path::Path) -> u64 {
    let of = |file: std::fs::DirEntry| {
        if file.path().is_dir() { size(&file.path()) } else { file.metadata().unwrap().len() }
    };
    std::fs::read_dir(dir).unwrap().map(|file| of(file.unwrap())).sum()
}

/// The blocks of a day on the public networks: one each ten seconds.
const DAY: u64 = 24 * 60 * 60 / 10;
/// About the bytes of a payment's proof, two notes in and two out.
const PROOF: usize = 644_000;
/// The most blocks of the public networks whose proofs are on the disk of a node that is no archive, each final soon
/// after it is made: those of an hour, of the sixth more that they are kept and of the one that their file is open.
const HOUR: usize = 480;

/// The payment of the `n`th turn, from where `node` stands, with a proof of so many bytes.
fn pays_at(node: &Test, n: u64, proof: usize) -> Tx {
    let mut tx = Tx { proof: vec![1; proof], ..pays(node, 1) };
    tx.nullifiers.iter_mut().for_each(|nullifier| nullifier[..8].copy_from_slice(&n.to_le_bytes()));
    tx
}

/// Has `node`, the one at the place `me` of [`begun`], hear of the `n`th block after the anchor, which holds a payment
/// if one is `paid`, and of the others' votes until it is final. Returns whether it gave that block its own.
fn hears_until_final(node: &Test, me: usize, n: u64, paid: bool) -> bool {
    node.set.store(anchor() + 2 + n * TURN, Relaxed);
    let (order, open) = (order(node), lock(&node.forks).state().course().unwrap().open(node.now()));
    let link = open.and_then(|(place, by)| Some(link_of(node, by?, place)));
    let tx = paid.then(|| pays_at(node, n, 1));
    let id = proposes(node, makes(node, tx.as_ref().as_slice(), link));
    // All are signed before it hears one: the last of them come once the block is final.
    let others = |said: Said| {
        let others = order.iter().filter(|relay| **relay != me);
        others.map(|relay| votes(node, &relays()[*relay], 0, said)).collect::<Vec<_>>()
    };
    let hears_all = |all: Vec<Vote>| {
        for vote in all {
            let mut peer = Peer::new(&lock(&node.forks)).0;
            node.final_said("127.0.0.1:9".parse().unwrap(), &mut peer, Message::Vote(Box::new(vote))).unwrap();
        }
    };
    let first = Said::First(Some(id), None);
    let (firsts, seconds) = (others(first), others(Said::Second(Some(id))));
    if order[0] != me {
        hears(node, order[0], Said::Proposal(id, None));
    }
    hears_all(firsts);
    listened(node);
    let voted = own(node).iter().any(|(_, said)| *said == first);
    hears_all(seconds);
    node.decided();
    assert_eq!(lock(&node.forks).last().unwrap().at.1, id, "the {n}th");
    voted
}

/// Does what a node does beside its votes as time passes: begins a new file of proofs and lets go of the old ones, and
/// writes down that it has a peer.
fn tidies(node: &Test) {
    let mut forks = lock(&node.forks);
    forks.lets_go(node.now()).unwrap();
    let last = forks.last().and_then(|last| forks.header(&last.at.1)).unwrap().time;
    drop(forks);
    lock(&node.away).here(node.now(), last);
}

/// Measures what a relay and a node that is none write with a block a turn, over as many as pass between two snapshots,
/// once a snapshot has all that a node can take back. Each block holds a payment if they are `paid`, with a proof of
/// one byte: what true ones add is said beside it, reckoned and not measured. A file of proofs has the blocks of ten
/// turns here and of sixty on the public networks, and it is written down once in five turns that the node has a peer,
/// there once in six.
fn writes(what: &str, paid: bool) {
    let folders = if paid { "written-paid" } else { "written" };
    let (nodes, early) = (begun(folders, 2), forks::KEEP as u64);
    // The steps between two snapshots.
    let blocks = 288 * chain::TARGET / TURN;
    for (name, me) in [("a relay", 0), ("a node", 4)] {
        let node = &nodes[me];
        stands_proven(node);
        let hears = |n: u64| {
            let voted = hears_until_final(node, me, n, paid);
            tidies(node);
            voted
        };
        for n in 1..=early {
            hears(n);
        }
        let before = written();
        let voted = (early + 1..=early + blocks).filter(|n| hears(*n)).count();
        let (went, kept) = (written() - before, size(&folder(folders, me)));
        eprintln!(
            "{what}, {name}: {} bytes a block, {voted} of {blocks} voted on; {} in a day of {DAY} blocks, and by hand \
             {} for the true proofs of 1,000 payments; {kept} in its folder, and by hand at most {} for the true \
             proofs of a payment in each of the {HOUR} blocks whose proofs are kept",
            went / blocks,
            went * DAY / blocks,
            1_000 * PROOF,
            HOUR * PROOF
        );
    }
}

#[test]
#[ignore = "a measurement: run alone, with --nocapture"]
fn what_a_relay_and_a_node_that_is_none_write_while_nobody_pays() {
    writes("nobody pays", false);
}

#[test]
#[ignore = "a measurement: run alone, with --nocapture"]
fn what_a_relay_and_a_node_that_is_none_write_with_a_payment_in_each_block() {
    writes("a payment in each block", true);
}

/// Measures the time from one final block of the relays to the next, as the first of them sees it, and how many turns
/// pass without a block: with four relays on, and with one of them off, whose places pass without a link. A turn and
/// the waits of a decision are ten times shorter in tests; a place is five turns long there and six elsewhere.
#[test]
#[ignore = "a measurement: run alone, with --nocapture"]
fn how_long_it_is_between_relays_blocks_with_one_of_four_relays_off() {
    for (what, name, on) in [("all four relays on", "paced", 4), ("one of four relays off", "paced-off", 3)] {
        let nodes = begun(name, 0);
        let nodes = &nodes[..on];
        run(nodes);
        until(|| at_least(nodes, RELAYS_FROM - 2));
        mines(&nodes[0], 1);
        until(|| at_least(nodes, RELAYS_FROM));
        // Sixty turns, and when each block was final.
        let (first, end) = (last(&nodes[0]).unwrap(), nodes[0].now() + 60 * TURN);
        let (mut to, mut finals) = (first, vec![]);
        while nodes[0].now() < end {
            thread::sleep(Duration::from_millis(5));
            if let Some(newer) = last(&nodes[0]).filter(|newer| *newer > to) {
                to = newer;
                finals.push(Instant::now());
            }
        }
        let mut waits: Vec<u128> = finals.windows(2).map(|two| (two[1] - two[0]).as_millis()).collect();
        waits.sort_unstable();
        let forks = lock(&nodes[0].forks);
        let time = |number: u64| forks.header(&forks.at(usize::try_from(number).unwrap()).unwrap()).unwrap().time;
        let (blocks, turns) = (to - first, (time(to) - time(first)) / TURN);
        eprintln!(
            "{what}: {blocks} blocks in {turns} turns of {TURN} s, {} turns without one; from one final block to the \
             next {} ms in the middle, {} at the longest",
            turns - blocks,
            waits[waits.len() / 2],
            waits[waits.len() - 1]
        );
    }
}

/// The bytes of each node of a test that came in over its links, and those that went out.
type Bytes = Arc<Vec<[AtomicU64; 2]>>;

/// Has the node that is the `by`th dial the `of`th, which listens at `to`, by way of a place that hands on all that
/// either sends and counts it.
fn links_counted(bytes: &Bytes, nodes: &[Arc<Test>], by: usize, (of, to): (usize, SocketAddr)) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    links(&nodes[by], listener.local_addr().unwrap());
    let ends = [listener.accept().unwrap().0, TcpStream::connect(to).unwrap()];
    for (from, giver, taker) in [(0, by, of), (1, of, by)] {
        let [mut from, mut to] = [from, 1 - from].map(|end: usize| ends[end].try_clone().unwrap());
        to.set_nodelay(true).unwrap();
        let bytes = bytes.clone();
        thread::spawn(move || {
            let mut part = vec![0_u8; 1 << 16];
            while let Ok(count @ 1..) = io::Read::read(&mut from, &mut part) {
                if to.write_all(&part[..count]).is_err() {
                    break;
                }
                bytes[giver][1].fetch_add(count as u64, Relaxed);
                bytes[taker][0].fetch_add(count as u64, Relaxed);
            }
            let _ = to.shutdown(std::net::Shutdown::Both);
        });
    }
}

/// Measures what goes over the links of four relays and of a node that is none, each linked to all the others, with a
/// block a turn: while nobody pays, and with a payment waiting in each whose proof is as long as a true one. What goes
/// by the computer's clock goes many times as often in tests: it is measured first, between two blocks, taken off, and
/// said, for where it is more than the blocks' own the rest says little.
#[test]
#[ignore = "a measurement: run alone, with --nocapture"]
fn what_goes_over_the_links_of_a_relay_and_a_node_that_is_none() {
    const BLOCKS: u64 = 60;
    let nodes = begun("line", 2);
    let bytes: Bytes = Arc::new(nodes.iter().map(|_| <[AtomicU64; 2]>::default()).collect());
    for node in &nodes {
        node.unlisted.store(true, Relaxed);
        stands_proven(node);
    }
    let places: Vec<SocketAddr> = nodes.iter().map(|node| run(std::slice::from_ref(node))[0]).collect();
    for by in 1..nodes.len() {
        places.iter().enumerate().take(by).for_each(|(of, to)| links_counted(&bytes, &nodes, by, (of, *to)));
    }
    let links = nodes.len() - 1;
    until(|| nodes.iter().all(|node| lock(&node.peers).len() == links));

    // The block of the `n`th turn after the anchor's, final at each.
    let next = |n: u64| {
        for node in &nodes {
            node.set.store(anchor() + 2 + n * TURN, Relaxed);
        }
        within(2, || nodes.iter().all(|node| lock(&node.forks).last().unwrap().at.0 == RELAYS_FROM + n));
    };
    let read = || bytes.iter().map(|of| [0, 1].map(|way| of[way].load(Relaxed).cast_signed()));
    let over = |runs: &dyn Fn()| {
        let (start, before) = (Instant::now(), read().collect::<Vec<_>>());
        runs();
        let went = read().zip(before).map(|(now, then)| [now[0] - then[0], now[1] - then[1]]).collect::<Vec<_>>();
        (i64::try_from(start.elapsed().as_millis()).unwrap(), went)
    };
    (0..10).for_each(next);
    let (idle, rest) = over(&|| thread::sleep(Duration::from_secs(20)));
    for (first, what, proof) in [(10, "nobody pays", 0), (10 + BLOCKS, "a payment in each block", PROOF)] {
        let turns = first..first + BLOCKS;
        let (took, went) = over(&|| {
            for n in turns.clone() {
                if proof > 0 {
                    let tx = pays_at(&nodes[4], n, proof);
                    let (id, stamp) = (tx.id(), mempool::stamp(&tx));
                    nodes[4].submit(tx, stamp).unwrap();
                    within(1, || nodes.iter().all(|node| lock(&node.pool).held(&id).is_some()));
                }
                next(n);
            }
        });
        let forks = lock(&nodes[4].forks);
        let block = |n: u64| forks.light(&forks.at(usize::try_from(RELAYS_FROM + n).unwrap()).unwrap()).unwrap();
        let paid: usize = turns.map(|n| block(n).txs.len()).sum();
        for (name, of, count) in [("a relay", 0..4, 4), ("a node", 4..5, 1)] {
            for (way, to) in ["in", "out"].into_iter().enumerate() {
                let each = |all: &[[i64; 2]]| all[of.clone()].iter().map(|bytes| bytes[way]).sum::<i64>() / count;
                let (all, clock) = (each(&went), each(&rest) * took / idle);
                let day = (all - clock) * DAY.cast_signed() / BLOCKS.cast_signed();
                eprintln!(
                    "{what}, {name} with {links} links, {to}: {all} bytes over {BLOCKS} blocks, {clock} of them by the \
                     clock; the others in a day of {DAY} blocks {day}"
                );
            }
        }
        eprintln!("{what}: {paid} payments in {BLOCKS} blocks, a proof of {proof} bytes in each");
        assert!(if proof == 0 { paid == 0 } else { paid as u64 + 2 >= BLOCKS }, "{paid} payments");
    }
}

/// The block `b` without the proofs of its payments.
fn light(b: &Block) -> Block {
    Block::decode(&b.light()).unwrap()
}

/// Two relays have a block with a payment and may have voted for it, a third lacks it, and all stop at once. The two
/// have it with its proof after that, and the third gets it so from them.
#[test]
fn after_all_relays_stop_at_once_those_that_had_a_block_give_its_proofs_to_one_that_lacked_it() {
    let nodes = begun("cut", 2);
    nodes[..3].iter().for_each(|node| _ = stands(node));
    let (b, clock) = (makes(&nodes[0], &[&pays(&nodes[0], 1)], None), nodes[0].clock);
    let id = b.header.id();
    for node in &nodes[..2] {
        proposes(node, copy(&b));
        assert!(takes(node, &id));
    }
    drop(nodes);
    let nodes: Vec<_> = (0..3).map(|relay| Arc::new(restarts("cut", relay, clock))).collect();
    for node in &nodes {
        stands(node);
    }
    let whole = |node: &Test| lock(&node.forks).block(&id).is_some_and(|held| held.encode() == b.encode());
    assert!(whole(&nodes[0]) && whole(&nodes[1]) && !whole(&nodes[2]));
    // Nothing brings the third to it without the proof.
    lock(&nodes[2].making).proves(Some(id), None);
    nodes[2].light("127.0.0.1:9".parse().unwrap(), light(&b)).unwrap();
    assert!(lock(&nodes[2].forks).header(&id).is_none() && !takes(&nodes[2], &id));
    // Two of the four relays: nothing becomes final meanwhile.
    run(&[nodes[0].clone(), nodes[2].clone()]);
    until(|| {
        lock(&nodes[2].making).proves(Some(id), None);
        whole(&nodes[2])
    });
}

/// The relays made a block final and keep back the proof of its payment. The node has a peer all the time.
#[test]
fn a_node_that_was_there_takes_no_block_without_its_proofs_however_long_they_are_kept_back() {
    let (there, node) = (alone("kept-there", 3), alone("kept-back", 3));
    knows(&node);
    let line = unread(&node);
    let b = makes(&there, &[&pays(&there, 1)], None);
    let (id, from) = (b.header.id(), "127.0.0.1:9".parse().unwrap());
    let shows = proof(lock(&node.votes).after(), id, &relays()[1..]);
    node.proves(&shows, from).unwrap();
    node.wants(from);
    let mut whole = false;
    for past in (0..=3 * turns::KEPT).step_by(usize::try_from(PLACE).unwrap()) {
        node.set.store(anchor() + 3 + past, Relaxed);
        node.makes();
        node.light(from, light(&b)).unwrap();
        for bytes in std::mem::take(&mut lock(&line.waiting).messages) {
            whole |= matches!(Message::decode(&bytes), Some(Message::GetMade(of)) if of == id);
            assert!(!matches!(Message::decode(&bytes), Some(Message::GetLight(_))));
        }
    }
    assert!(whole, "it asks for all of it");
    assert!(lock(&node.forks).header(&id).is_none());
    assert_eq!(stood(&node).0, RELAYS_FROM - 1);
    brings(&node, b);
    assert_eq!(last(&node), Some(RELAYS_FROM), "once the proof comes");
}

/// A node had a peer until just before a block with a payment, and has one again so long after it that others have its
/// proof still, or no more.
#[test]
fn a_node_that_was_away_takes_a_block_without_its_proofs_only_if_it_is_older_than_they_are_kept() {
    for (name, past, old) in [("back-early", turns::KEPT - 1, false), ("back-late", turns::KEPT, true)] {
        let (there, node) = (alone(&format!("{name}-there"), 3), alone(name, 2));
        knows(&node);
        // So long before that it counts as away in both cases: the block's age alone decides.
        lock(&node.away).here(anchor(), anchor());
        let first = makes(&there, &[&pays(&there, 1)], None);
        let id = proposes(&there, copy(&first));
        decides(&there, &id);
        there.set.store(anchor() + 4, Relaxed);
        let next = makes(&there, &[], None).header.id();

        node.set.store(first.header.time + past, Relaxed);
        let _line = unread(&node);
        // It is the first the node hears of anyone.
        let from = "127.0.0.1:9".parse().unwrap();
        node.proves(&proof((RELAYS_FROM, id), next, &relays()[1..]), from).unwrap();
        says(&node, Message::Ran(vec![first.header.clone()])).unwrap();
        node.light(from, light(&first)).unwrap();
        assert_eq!(stood(&node).0, if old { RELAYS_FROM } else { RELAYS_FROM - 1 }, "{name}");
        if old {
            let forks = lock(&node.forks);
            assert!(forks.block(&id).is_none() && forks.light(&id).unwrap().encode() == first.light());
            assert_eq!(forks.state().tip(), id);
        } else {
            // It is asked for as any other, and comes in whole alone.
            let shows = proof(lock(&node.votes).after(), id, &relays()[1..]);
            node.proves(&shows, from).unwrap();
            node.wants(from);
            node.light(from, light(&first)).unwrap();
            assert_eq!(stood(&node).0, RELAYS_FROM - 1, "{name}");
            brings(&node, first);
            assert_eq!(stood(&node).0, RELAYS_FROM, "with it");
        }
        // It opens on that block again, which it cannot check a second time.
        let clock = node.clock;
        drop(node);
        let node = restarts(name, 4, clock);
        assert_eq!((stood(&node), lock(&node.forks).state().tip()), ((RELAYS_FROM, id), id), "{name}");
    }
}

/// A node was away and has a block without its proofs from a way it has given up. The proof that it is final comes as
/// any other does.
#[test]
fn a_block_that_lies_here_without_its_proofs_is_final_by_a_proof_that_comes_as_any_other() {
    for (name, past, old) in [("lies-early", turns::KEPT - 1, false), ("lies-late", turns::KEPT, true)] {
        let (there, node) = (alone(&format!("{name}-there"), 3), alone(name, 2));
        knows(&node);
        // So long before that it counts as away in both cases: the block's age alone decides.
        lock(&node.away).here(anchor(), anchor());
        let b = makes(&there, &[&pays(&there, 1)], None);
        node.set.store(b.header.time + past, Relaxed);
        let _line = unread(&node);
        node.makes();
        lock(&node.forks).without(&light(&b)).unwrap();
        assert!(lock(&node.making).behind.is_none());
        let shows = proof(lock(&node.votes).after(), b.header.id(), &relays()[1..]);
        node.proves(&shows, "127.0.0.1:9".parse().unwrap()).unwrap();
        assert_eq!(stood(&node).0, if old { RELAYS_FROM } else { RELAYS_FROM - 1 }, "{name}");
        assert_eq!(lock(&node.unmarked).is_none(), old, "it does not say that it keeps to a chain of its own");
    }
}

/// A node was away for so many blocks, each with a payment, and comes back to two peers that have them all. The first,
/// which it asks first, shows it the way and then says of each block that it has none, as one does that has read as
/// much for that address as it may. It goes to the last by a proof, or by its release where votes are no longer good.
/// Returns how long that takes, and says how far it is with every thousandth block.
fn comes_back(name: &str, blocks: u64, released: bool) -> Duration {
    let [first, other] = ["first", "other"].map(|of| alone(&format!("{name}-{of}"), 3));
    let node = alone(name, 2);
    knows(&node);
    lock(&node.away).here(anchor(), anchor());
    let began = Instant::now();
    let make = |n: u64| {
        for there in [&first, &other] {
            there.set.store(anchor() + 3 + n * TURN, Relaxed);
        }
        let b = makes(&first, &[&pays_at(&first, n, 1)], None);
        for there in [&first, &other] {
            decides(there, &proposes(there, copy(&b)));
        }
        if n.is_multiple_of(1_000) {
            eprintln!("{n} of {blocks} blocks made after {} s", began.elapsed().as_secs());
        }
        b.header.id()
    };
    let ids: Vec<hash::Digest> = (1..=blocks).map(make).collect();
    let end = lock(&first.forks).last().unwrap().at;
    assert_eq!(end, (RELAYS_FROM + blocks - 1, ids[ids.len() - 1]));
    node.set.store(first.set.load(Relaxed), Relaxed);
    if released {
        lock(&node.forks).names(Some(release(&first, end)));
    }

    let spent = || {
        for list in [&first.reads_of, &first.given] {
            *lock(list) = vec![("127.0.0.1".parse().unwrap(), now(), u32::MAX)];
        }
    };
    spent();
    let start = Instant::now();
    run(std::slice::from_ref(&node));
    links(&node, run(std::slice::from_ref(&first))[0]);
    until(|| node.voters().len() == 1);
    let lacks = node.voters()[0];
    if !released {
        node.proves(&proof(end, [6; 64], &relays()[..3]), lacks).unwrap();
    }
    until(|| lock(&node.making).behind.is_some());
    links(&node, run(std::slice::from_ref(&other))[0]);
    let thousands = AtomicU64::new(0);
    within(blocks / 5, || {
        spent();
        let at = lock(&node.forks).last().unwrap().at;
        if thousands.swap(at.0 / 1_000, Relaxed) < at.0 / 1_000 {
            eprintln!("back up to the block {} of {} after {} s", at.0, end.0, start.elapsed().as_secs());
        }
        at == end
    });
    let took = start.elapsed();
    assert!(node.voters().contains(&lacks) && node.voters().len() == 2, "both links stand");
    assert_eq!(blamed(&node, "127.0.0.1:9"), 0);
    let forks = lock(&node.forks);
    let whole = |id: &hash::Digest| forks.block(id).is_some();
    assert!(!whole(&ids[0]) && forks.light(&ids[0]).unwrap().txs.len() == 1, "what it missed for good");
    assert!(whole(&ids[ids.len() - 1]), "and what others have still");
    took
}

#[test]
fn a_node_that_was_away_comes_back_though_the_peer_it_asks_first_has_none_of_the_blocks() {
    comes_back("back-lacks", turns::KEPT / TURN + 40, false);
}

/// Measures how long a node takes that was away for a day of blocks on the public networks. The wait before another
/// peer is asked is five times shorter in tests, and the peer asked first has none of them: the longest it may take but
/// for the line and for true proofs of the last hour.
#[test]
#[ignore = "a measurement: run alone, with --nocapture"]
fn how_long_a_node_takes_that_was_away_for_a_day() {
    let took = comes_back("back-day", DAY, true);
    eprintln!("{DAY} blocks in {} s", took.as_secs());
}

/// A node stops with a block it had without its proofs, before votes made that final here: it asks for it anew.
#[test]
fn a_block_that_came_without_its_proofs_is_forgotten_at_a_start_unless_it_is_final() {
    let (there, node) = (alone("half-there", 3), alone("half", 3));
    let b = makes(&there, &[&pays(&there, 1)], None);
    let id = b.header.id();
    lock(&node.forks).without(&light(&b)).unwrap();
    let finish = |node: &Test| lock(&node.forks).finish(&id, &[], finals::BACK, node.now(), |_| true);
    assert_eq!(finish(&node), Ok(forks::Finished::Deep), "nobody said that it may");
    assert!(lock(&node.forks).header(&id).is_some());
    let clock = node.clock;
    drop(node);
    let node = restarts("half", 4, clock);
    node.set.store(anchor() + 3, Relaxed);
    assert!(lock(&node.forks).header(&id).is_none());
    lock(&node.forks).without(&light(&b)).unwrap();
    lock(&node.forks).trusts(id);
    assert_eq!(finish(&node), Ok(forks::Finished::Final(true)));
}

/// Once no other node has them an archive node still does: away for long, it waits for a block with its proofs, and it
/// keeps them after a start too.
#[test]
fn an_archive_node_takes_no_block_without_its_proofs_and_lets_none_go() {
    let there = alone("archive-there", 3);
    drop(alone("archive", 2));
    let dir = folder("archive", 4);
    let opens = || Node::open(&dir, true, Machine::here(), (|_, _| [0; 32]) as Work, (|_| true) as ProofOk).unwrap();
    let node = starts(opens(), None, 0);
    node.set.store(anchor() + 2, Relaxed);
    knows(&node);
    lock(&node.away).here(anchor(), anchor());
    let first = makes(&there, &[&pays(&there, 1)], None);
    let id = proposes(&there, copy(&first));
    decides(&there, &id);
    there.set.store(anchor() + 4, Relaxed);
    let next = makes(&there, &[], None).header.id();

    node.set.store(first.header.time + turns::KEPT, Relaxed);
    let _line = unread(&node);
    node.makes();
    assert!(lock(&node.away).missed(first.header.time));
    let from = "127.0.0.1:9".parse().unwrap();
    node.proves(&proof((RELAYS_FROM, id), next, &relays()[1..]), from).unwrap();
    says(&node, Message::Ran(vec![first.header.clone()])).unwrap();
    node.light(from, light(&first)).unwrap();
    assert_eq!(lock(&node.forks).without(&light(&first)), Err(forks::Refused::Header));
    assert_eq!(stood(&node).0, RELAYS_FROM - 1);
    let shows = proof(lock(&node.votes).after(), id, &relays()[1..]);
    node.proves(&shows, from).unwrap();
    brings(&node, first);
    assert_eq!(stood(&node).0, RELAYS_FROM);

    let now = node.now();
    lock(&node.forks).save().unwrap();
    drop(node);
    // On the chain it opens now relays make the blocks: a node that is no archive lets proofs go by their time.
    let node = opens();
    let mut forks = lock(&node.forks);
    for times in [0, 2, 4, 6] {
        forks.lets_go(now + times * turns::KEPT).unwrap();
    }
    assert!(forks.last().unwrap().at.1 == id && forks.block(&id).is_some());
}

/// A block with work and payments, as miners make them while no relay's block becomes final.
#[test]
fn a_mined_block_is_taken_with_its_proofs_alone_whatever_its_work() {
    let node = well_after("worked", None);
    node.set.store(node.now() + turns::MINED, Relaxed);
    told(&node, &pays(&node, 1));
    let mut forks = node.chain();
    let miner = Miner::Shielded(Box::new(MINER.clone()));
    let (b, _) = node.beside(&mut forks, &miner).unwrap().unwrap();
    assert!(b.txs.len() == 1 && b.header.difficulty > 0);
    let (tip, now) = (forks.state().tip(), node.now());
    assert_eq!(forks.add(&light(&b), node.work, now, |_| true), Err(forks::Refused::Header));
    assert_eq!(forks.without(&light(&b)), Err(forks::Refused::Header), "nor on votes: miners' blocks come whole");
    let mut other = copy(&b);
    other.header.nonce += 1;
    assert!(matches!(forks.add(&other, node.work, now, |_| false), Err(forks::Refused::Invalid(_))));
    assert_eq!(forks.state().tip(), tip);
    assert_eq!(forks.add(&b, node.work, now, |_| true), Ok(true));
}

/// A node lets the proofs of a final block's payments go in time, and has those of one that is not final for as long as
/// it may become so. It opens on what is left.
#[test]
fn proofs_go_once_they_are_kept_for_long_enough_and_their_block_is_final() {
    let node = alone("gone", 3);
    let first = proposes(&node, makes(&node, &[&pays(&node, 1)], None));
    decides(&node, &first);
    let from = node.now();
    let whole = |node: &Test, id: &hash::Digest| lock(&node.forks).block(id).is_some();
    let goes = |now: u64| lock(&node.forks).lets_go(now).unwrap();
    goes(from);
    goes(from + 2 * turns::KEPT);
    goes(from + 4 * turns::KEPT);
    assert!(whole(&node, &first), "not before a snapshot has a chain on which relays make the blocks");
    lock(&node.forks).save().unwrap();

    node.set.store(anchor() + 4, Relaxed);
    let next = proposes(&node, makes(&node, &[&pays(&node, 2)], None));
    let from = from + 5 * turns::KEPT;
    goes(from);
    // One second less than so old, a node that was away takes a block with its proofs alone: for a while more it is
    // given them.
    goes(from + turns::KEPT + turns::KEPT / 6 - 1);
    assert!(whole(&node, &first) && whole(&node, &next));
    goes(from + 2 * turns::KEPT);
    assert!(!whole(&node, &first) && whole(&node, &next));
    decides(&node, &next);
    goes(from + 3 * turns::KEPT);
    assert!(!whole(&node, &next));
    let clock = node.clock;
    drop(node);
    let node = restarts("gone", 4, clock);
    assert_eq!((stood(&node), lock(&node.forks).state().tip()), ((RELAYS_FROM + 1, next), next));
    assert!(lock(&node.forks).light(&first).is_some_and(|b| b.txs.len() == 1));
}
