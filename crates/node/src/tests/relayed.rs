//! Relays that make the blocks, on nodes in this process: with the feature `relay-blocks` alone, since no network has a
//! height from which they do.

use super::*;
use crate::made::blank;
use finality::Said;
use money::RELAYS_FROM;
use peer::{Final, Made, Vote};
use std::collections::{BTreeSet, VecDeque};
use turns::{Link, PLACE, SILENT, TURN};

/// The four relays' identities.
fn relays() -> [keys::Identity; 4] {
    [21, 22, 23, 24].map(|seed| keys::Identity::new([seed; 32]))
}

/// The posting of a bond for `relay`, with the end of its links. `n` and the number after it tell it apart.
fn bonds(state: &State, n: u8, relay: &keys::Identity) -> Tx {
    let owner = keys::transparent(&[4; 32], 0);
    let end = turns::link(&keys::node_name(relay.key()), &relay.links(UNTIL), 0);
    let claim = tx::Claim::linked(relay, &keys::t_address(&owner), UNTIL, Some(*end), [1; 32]);
    let tx = Tx { nullifiers: vec![[n; 64], [n + 1; 64]], ..paying_from(state.tree().root()) };
    posted(tx, claim, &owner)
}

/// The chain that ends in the anchor. It registers the relays by equal bonds, and once a word may carry the end of a
/// chain of links, a later one of each brings it.
static CHAIN: LazyLock<Vec<Block>> = LazyLock::new(|| {
    let (mut state, owner) = (State::default(), keys::transparent(&[4; 32], 0));
    let to = keys::t_address(&owner);
    let post = |state: &State, n: u8, relay: &keys::Identity| {
        let t_outputs = vec![tx::TOutput { value: money::COIN, t_addr: to }];
        let nullifiers = vec![[n; 64], [n + 1; 64]];
        let tx = Tx { nullifiers, t_outputs, ..paying_from(state.tree().root()) };
        posted(tx, tx::Claim::new(relay, &to, UNTIL - 1, [1; 32]), &owner)
    };
    let brings = |state: &State, posting: hash::Digest, relay: &keys::Identity| {
        let end = turns::link(&keys::node_name(relay.key()), &relay.links(UNTIL), 0);
        let claim = tx::Claim::linked(relay, &to, UNTIL, Some(*end), [1; 32]);
        let (nullifiers, outputs, proof) = (vec![], vec![], vec![]);
        let (t_inputs, bond) = (vec![input(&owner, posting)], Some(tx::Bond::Rename(posting, claim)));
        let t_outputs = vec![tx::TOutput { value: money::COIN - 2 * tx::STEP, t_addr: to }];
        let mut tx = Tx { nullifiers, outputs, proof, t_inputs, t_outputs, bond, ..paying_from(state.tree().root()) };
        tx.fee = 2 * tx::STEP;
        tx.t_inputs[0].signature = keys::t_sign(&owner, &tx.id(), [4; 32]).into();
        tx
    };
    let mut postings = vec![];
    let blocks = (0..RELAYS_FROM).map(|height| {
        let txs: Vec<Tx> = match height {
            FUNDED => (10..).step_by(2).zip(&relays()).map(|(n, relay)| post(&state, n, relay)).collect(),
            money::LINKS_FROM => {
                postings.iter().zip(&relays()).map(|(posting, relay)| brings(&state, *posting, relay)).collect()
            }
            _ => vec![],
        };
        if height == FUNDED {
            postings = txs.iter().map(Tx::id).collect();
        }
        let b = next(&state, txs, dated(height));
        state.apply(&b, &[0; 32], now(), |_| true, &state::Machine::here()).unwrap();
        b
    });
    let blocks: Vec<Block> = blocks.collect();
    assert!(state.bonds().registered().iter().all(|(_, held)| held.links.is_some()));
    blocks
});

/// The input that spends the first output of `tx`, `payer`'s, not signed yet.
fn input(payer: &keys::Spend, tx: hash::Digest) -> tx::TInput {
    tx::TInput {
        tx,
        index: 0,
        key: (*payer.ml_dsa.verification_key.as_ref()).into(),
        other: keys::t_other(payer),
        signature: [0; keys::T_SIGNATURE].into(),
        locked: None,
        fallback: None,
        multi: None,
        unsigned: None,
    }
}

/// The anchor's time.
fn anchor() -> u64 {
    CHAIN[CHAIN.len() - 1].header.time
}

/// The relays and a node that is none, on the chain that ends in the anchor. Their clocks are `late` seconds past its
/// time.
fn begun(name: &str, late: u64) -> Vec<Arc<Test>> {
    // One clock for all: a turn of the test network is a second, and to open them all takes longer.
    let clock = i64::try_from(anchor() + late).unwrap() - i64::try_from(now()).unwrap();
    let make = |(at, relay)| opened(&format!("{name}-{at}"), &CHAIN, |_| true, |node| starts(node, relay, clock));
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

/// A payment told apart by `with`.
fn pays(node: &Test, with: u8) -> Tx {
    Tx { nullifiers: vec![[with; 64], [with + 100; 64]], proof: vec![with], ..payment(node) }
}

/// Tells `node` of `tx` as a peer does, so that it waits there, if no other node has told it before.
fn told(node: &Test, tx: &Tx) {
    let peer = "127.0.0.1:9".parse().unwrap();
    let _ = node.told_all(Tx::decode(&tx.encode()).unwrap(), mempool::stamp(tx), peer);
    assert!(lock(&node.pool).held(&tx.id()).is_some());
}

/// The final block of `node` that holds the payment `tx`.
fn holds(node: &Test, tx: &Tx) -> Option<Block> {
    let forks = lock(&node.forks);
    let last = forks.last()?.at.0;
    let mut ids = (RELAYS_FROM..=last).filter_map(|number| forks.at(usize::try_from(number).unwrap()));
    ids.find_map(|id| forks.block(&id).filter(|block| block.txs.iter().any(|held| held.id() == tx.id())))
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
        told(node, &tx);
        lock(&node.pool).opens(&tx.id(), Instant::now());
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
    let nodes = begun("back", turns::ALONE);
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
        let last = forks.last().and_then(|last| forks.header(&last.at.1)).cloned();
        last.is_some_and(|last| last.difficulty == 0)
    };
    until(|| nodes[..3].iter().all(|node| relayed(node)));
    followed(&nodes[2]);
    lists(&nodes[2], 3);
    reads(&nodes[2], third, &mut wallet::Ledger::new(wallet::Viewer::new(&[9; 32], 1)));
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
    let (mut forks, time) = (lock(&node.forks), node.now());
    let last = forks.ripest().unwrap();
    let make = |state: &mut State, machine: &state::Machine| {
        let mut b = blank(time.saturating_sub(TURN - 1).next_multiple_of(TURN), last);
        (b.txs, b.link) = (txs.iter().map(|tx| Tx::decode(&tx.encode()).unwrap()).collect(), link);
        state.completes(&mut b, machine).map(|()| b)
    };
    forks.makes(time, |_| true, make).unwrap().unwrap()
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
    lock(&node.making).fresh(id, &forks, node.now())
}

/// The node that is no relay, by itself: the anchor is final there and its clock stands `late` seconds after it.
fn alone(name: &str, late: u64) -> Arc<Test> {
    let node = begun(name, 0).pop().unwrap();
    node.set.store(anchor() + late, Relaxed);
    decides(&node, &CHAIN[CHAIN.len() - 1].header.id());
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

#[test]
fn a_relay_whose_links_are_not_hashed_yet_as_its_place_opens_shows_its_link_once_they_are() {
    let nodes = begun("hashed", 0);
    for node in &nodes {
        decides(node, &CHAIN[CHAIN.len() - 1].header.id());
        node.set.store(anchor() + PLACE, Relaxed);
    }
    let by = drawn(&nodes[0]).1.unwrap();
    let (own, start) = (nodes.iter().find(|node| keys::node_name(node.identity.key()) == by).unwrap(), Instant::now());
    until(|| {
        own.makes();
        let forks = lock(&own.forks);
        lock(&own.making).proposal(&forks, own.now()).is_some()
    });
    assert!(start.elapsed() < Duration::from_secs(TURN), "without its link it has a block only a turn later");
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

/// Two blocks of one step have a number each, which the calls for exchanges go by: the last one's names it, and it has
/// one confirmation.
#[test]
fn the_calls_count_two_blocks_of_one_step_as_two() {
    let node = alone("rpc-count", 1);
    let call = |method: &str, params: &str| {
        ::rpc::parse(&crate::rpc::called(&node, Some(method), &::rpc::parse(params).unwrap()).unwrap()).unwrap()
    };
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

/// The same with the proof that the anchor is final, so that a block mined next names it: one that names none carries
/// payments at once.
fn stands_proven(node: &Test) -> Vec<usize> {
    let [before, anchor] = [2, 1].map(|back| CHAIN[CHAIN.len() - back].header.id());
    let proof = proof((RELAYS_FROM - 2, before), anchor, &relays()[..3]).encode();
    let marked = lock(&node.forks).finish(&anchor, &proof, finals::BACK, node.now(), |_| true);
    assert!(matches!(marked, Ok(forks::Finished::Final(_))));
    stands(node)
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
    // Each question for a small block counts as one.
    asks(Message::GetMade(id));
    for _ in 0..600 {
        asks(Message::GetPayments(id, vec![0]));
    }
    asks(Message::GetMade(id));
    asks(Message::GetPayments(id, vec![0]));
    let count = |heard: &[Message]| {
        let given =
            heard.iter().filter_map(|said| if let Message::Payments(_, txs) = said { Some(txs.len()) } else { None });
        let given: Vec<usize> = given.collect();
        (given.len(), given.iter().sum::<usize>(), heard.iter().filter(|said| matches!(said, Message::Made(_))).count())
    };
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
    let node = Node::open(&dir, false, Machine::here(), (|_, _| [0; 32]) as Work, (|_| true) as ProofOk).unwrap();
    let node = starts(node, relays().into_iter().nth(relay), clock);
    *lock(&node.ours) = dir.join("ours").exists().then(|| Ours::read(&dir));
    stands(&node);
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
    lock(&node.making).proposal(&forks, node.now()).unwrap()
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
    assert!(lock(&node.making).proposal(&forks, node.now()).is_none());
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

/// The relay has no file of names, and nothing is final for some steps. Mined blocks carry the payments, and with the
/// file there and the relay started again the decision that waited ends with the highest of them that has another on
/// it.
#[test]
fn a_relay_without_its_file_of_names_ends_the_decision_that_waited_once_the_file_is_there() {
    let nodes = begun("silent", 2);
    let order = stands(&nodes[4]);
    let (node, dir) = (&nodes[order[0]], folder("silent", order[0]));
    *lock(&node.ours) = Some(Ours::read(&dir));
    stands_proven(node);
    let (after, clock) = (lock(&node.votes).after(), node.clock);
    let [hour, soon, later, last] = [0, 1, 9, 10].map(|steps| turns::ALONE + steps * chain::TARGET);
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
    let (votes, now) = (files("silent", order[0]), node.now());
    drop(nodes);

    names(&dir, &order);
    let node = again("silent", order[0], clock, &votes);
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
        lock(&node.making).proposal(&forks, node.now()).is_some()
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
    assert!(mines_at(turns::ALONE - 1).iter().all(Vec::is_empty));
    assert!(mines_at(turns::ALONE + 1).iter().all(|txs| *txs == [tx.id()]));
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

/// The other two gave the block both their votes, and nobody hands the proposal on: the one that comes back gives its
/// second vote for none once its wait is over, and the next round has the block again.
#[test]
fn a_relay_that_stopped_between_its_two_votes_goes_on_with_the_others_though_the_proposer_is_gone() {
    // It is the one that proposes in the next round, and then one that is not.
    for back in [1, 2] {
        let name = format!("gone-{back}");
        let nodes = begun(&name, 2);
        let order = nodes[..4].iter().map(|node| stands(node)).collect::<Vec<_>>().swap_remove(0);
        let b = makes(&nodes[order[0]], &[&pays(&nodes[0], 1)], None);
        let mut three: Vec<_> = order[1..].iter().map(|relay| nodes[*relay].clone()).collect();
        drop(nodes);
        for (at, node) in (1..).zip(&three) {
            gives_both(node, &order, at, &b);
        }
        let clock = three.remove(back - 1).clock;
        let returned = Arc::new(again(&name, order[back], clock, &torn(&name, order[back])));
        let id = b.header.id();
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
        }
        // Blocks go on, and nothing it said is against anything else it said.
        let tx = pays(&three[0], 3);
        told(&three[0], &tx);
        within(2, || three.iter().all(|node| holds(node, &tx).is_some()));
        assert!(three.iter().all(|node| lock(&node.wrongs).is_empty()));
    }
}

/// It knows of no payment and no place is open, so it has no block of its own. That proposal and its block are all it
/// hears.
#[test]
fn a_relay_with_no_block_of_its_own_votes_for_the_first_one_proposed() {
    let nodes = begun("blockless", 2);
    let order = nodes[..4].iter().map(|node| stands(node)).collect::<Vec<_>>().swap_remove(0);
    let node = &nodes[order[2]];
    let b = makes(node, &[&pays(node, 1)], None);
    let id = b.header.id();
    hears(node, order[0], Said::Proposal(id, None));
    passes_a_round(node);
    let forks = lock(&node.forks);
    assert!(lock(&node.making).proposal(&forks, node.now()).is_none());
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
    // It settles nothing and holds no payment.
    let bare = makes(&node, &[], None);
    let id = bare.header.id();
    for (round, id) in [(0, id), (0, [1; 64]), (1, [2; 64]), (4, [3; 64])] {
        hears_in(&node, order[0], round, Said::Proposal(id, None));
    }
    passes_a_round(&node);
    let fetched: BTreeSet<_> = asked(&line).into_iter().collect();
    assert_eq!(fetched, BTreeSet::from([id]), "no second one in a round, none out of turn and none of a later round");
    brings(&node, bare);
    assert!(has(&node, &id) && !begun(&node), "it is no reason");

    let (node, order) = watches("reason-next");
    let line = unread(&node);
    let paid = makes(&node, &[&pays(&node, 1)], None);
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
        told(&node, &pays(&node, n));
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
        let other = makes(&node, &[&pays(&node, n + 40)], None);
        let id = proposes(&node, other);
        decides(&node, &id);
        node.makes();
    }
    panic!("it proposed {refused} times only");
}

#[test]
fn a_block_that_settles_nothing_is_refused_and_a_place_passes_without_its_link_only_after_a_turn() {
    let node = alone("places", 3);
    let bare = proposes(&node, makes(&node, &[], None));
    assert!(!takes(&node, &bare), "no place is open");
    // The first place opens. The relay drawn for it has a link.
    node.set.store(anchor() + PLACE, Relaxed);
    node.makes();
    let opened = Instant::now();
    let (place, by) = lock(&node.forks).state().course().unwrap().open(node.now()).unwrap();
    let link = link_of(&node, by.unwrap(), place);
    let unlinked = proposes(&node, makes(&node, &[], None));
    let early = takes(&node, &unlinked);
    assert!(!early || opened.elapsed() >= Duration::from_secs(TURN), "its relay may still show it");
    let linked = proposes(&node, makes(&node, &[], Some(link)));
    assert!(takes(&node, &linked));
    until(|| takes(&node, &unlinked));
    assert!(opened.elapsed() >= Duration::from_secs(TURN));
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
    let (mut link, hashed) = (reader(to), AtomicU64::new(0));
    (link.until, link.finals) = (until, Some(NAMED));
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
    let node = alone("wallet-waits", 3);
    mines(&node, 3);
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
    let node = alone("check-beside", 3);
    mines(&node, 4);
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
    node.set.store(self::anchor() + 3, Relaxed);
    refused(&node, &views, &gives(&late), "by the steps since, whatever the clock says");
    for (view, _) in &views {
        let mut ledger = payee(Some(view));
        assert!(follows(plays(&node, gives(&early)), &mut ledger, None, node.now()).0.unwrap());
        assert_eq!(received(&ledger), 7, "in time");
    }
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
            let (prev, time) = (mined[mined.len() - 1].id(), last.time + turns::ALONE);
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
    // One of a time no clock comes to, under a last one whose time is good, that they signed.
    let far = Block { header: Header { time: u64::MAX / 2, ..other.header.clone() }, ..copy(&other) };
    let last = Block {
        header: Header { prev: far.header.id(), nonce: far.header.nonce + 1, ..other.header.clone() },
        ..other
    };
    let signed = proof((anchor.0 + 1, far.header.id()), last.header.id(), &relays()[..3]);
    let swaps: Alters = Arc::new(move |ask, answer| match ask {
        Message::GetNewest => Message::Final(Box::new(signed.clone())),
        Message::GetRan(_) => Message::Ran(vec![last.header.clone(), far.header.clone()]),
        Message::GetBody(of) if *of == far.header.id() => Message::Body(Box::new(copy(&far))),
        Message::GetBody(of) if *of == last.header.id() => Message::Body(Box::new(copy(&last))),
        _ => answer,
    });
    refused(swaps, "a step that never comes");

    for (view, _) in &views {
        let (mut ledger, good) = (payee(Some(view)), gives(Some(proof(anchor, id, &relays()[..3]))));
        let (came, hashed) = follows(plays(&node, good), &mut ledger, None, node.now());
        assert!(came.unwrap() && hashed == 0 && received(&ledger) == 7);
    }
}
