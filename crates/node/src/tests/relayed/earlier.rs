//! What an earlier release left behind: the folders of its nodes on a chain on which relays vote, closed and cut off, a
//! relay's files between two of its votes, and its wallets' views. This program goes on from each past the height from
//! which relays make the blocks. `OLD_FILES` names the folder they lie in.

use super::*;
use std::path::{Path, PathBuf};
use tx::Bond;

/// The last blocks of the chain that five nodes left and of the one that one of them went on with alone.
const SHORT: u64 = 66;
const LONG: u64 = 650;

/// Has the height from which relays make the blocks be one that is `late`, past the long chain's end.
#[track_caller]
fn needs(late: bool) {
    assert_eq!(RELAYS_FROM > LONG, late, "a build with the other height");
}

fn earlier(what: &str) -> PathBuf {
    PathBuf::from(std::env::var_os("OLD_FILES").expect("OLD_FILES names the folder")).join(what)
}

fn copied(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for entry in std::fs::read_dir(from).unwrap().map(Result::unwrap) {
        let to = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copied(&entry.path(), &to);
        } else {
            std::fs::copy(entry.path(), to).unwrap();
        }
    }
}

/// Lays a copy of the folder `from` where the test `name` has the one of `relay`.
fn lays(name: &str, relay: usize, from: &Path) -> PathBuf {
    let dir = folder(name, relay);
    let _ = std::fs::remove_dir_all(&dir);
    copied(from, &dir);
    dir
}

/// The `relay` of the test `name`, the fifth being none, started from a copy of the folder `from`.
fn opens(name: &str, relay: usize, from: &str, clock: i64) -> Arc<Test> {
    lays(name, relay, &earlier(from));
    starts_there(name, relay, clock)
}

fn starts_there(name: &str, relay: usize, clock: i64) -> Arc<Test> {
    let node = restarts(name, relay, clock);
    knows(&node);
    Arc::new(node)
}

/// How far a clock that stands at `time` is from the computer's.
fn clock(time: u64) -> i64 {
    i64::try_from(time).unwrap() - i64::try_from(now()).unwrap()
}

/// Has `node` hold all that its folder had: the state after the block `top` as the earlier release had it, each block,
/// the last two with their proofs, which a node that is no archive keeps from its last snapshot on, and the last final
/// one with its proof. Nothing was set aside to begin anew.
#[track_caller]
fn whole(node: &Test, dir: &Path, top: u64, last_one: u64) {
    let forks = lock(&node.forks);
    let at = |height: u64| forks.at(usize::try_from(height).unwrap()).unwrap();
    assert_eq!(forks.state().height(), top + 1);
    // Its bytes have their coins in no order of their own.
    let theirs = std::fs::read(earlier(&format!("state-{top}"))).unwrap();
    assert!(*forks.state() == State::decode(&theirs).unwrap());
    assert!((0..=top).all(|height| forks.light(&at(height)).is_some_and(|b| b.header.height == height)));
    assert!((top - 1..=top).all(|height| forks.block(&at(height)).is_some()));
    let last = forks.last().unwrap();
    assert_eq!(last.at, (last_one, at(last_one)));
    assert_eq!(Final::decode(&last.proof).unwrap().block, last.at.1);
    let mut names = std::fs::read_dir(dir).unwrap().map(|entry| entry.unwrap().file_name());
    assert!(names.all(|name| !name.to_string_lossy().starts_with("unread")));
}

/// Puts the next block, with `txs`, on the chain that left `state` and gives it to each of `nodes`. It names the last
/// final one that the first of them knows.
fn adds(state: &mut State, txs: Vec<Tx>, nodes: &[Arc<Test>]) {
    let mut b = next(state, txs, dated(state.height()));
    b.header.last = lock(&nodes[0].forks).last().unwrap().at.1;
    state.apply(&b, &[0; 32], now(), |_| true, &state::Machine::here()).unwrap();
    for node in nodes {
        lock(&node.forks).add(&b, |_, _| [0; 32], node.now(), |_| true).unwrap();
    }
}

/// The relays' words with the end of their links, each paid with the coin its bond was posted with.
fn brings_links(state: &State) -> Vec<Tx> {
    let bonds = state.bonds().registered();
    let each = relays().map(|relay| {
        let name = keys::node_name(relay.key());
        let posting = bonds.iter().find(|(_, held)| held.name == name).unwrap().0;
        changes(state, (posting, money::COIN), Bond::Rename(posting, word(&relay, UNTIL)))
    });
    each.into()
}

/// Has each of the `nodes` of the test `name` go by its own folder alone: the key in it, the one a bond names for each of
/// the four relays, and votes' files, of which no two nodes have one alike.
#[track_caller]
fn each_by_its_own(name: &str, nodes: &[Arc<Test>]) {
    let mut before: Vec<([u8; 32], Vec<u8>)> = vec![];
    for (at, node) in nodes.iter().enumerate() {
        let seed = std::fs::read(folder(name, at).join("identity")).unwrap().try_into().unwrap();
        let key = keys::node_name(keys::Identity::new(seed).key());
        assert_eq!(key, keys::node_name(node.identity.key()), "{at}");
        assert_eq!(relays().iter().position(|relay| keys::node_name(relay.key()) == key), (at < 4).then_some(at));
        let files = files(name, at);
        assert!(before.iter().all(|(other, votes)| *other != key && !files.contains(votes)), "{at}");
        before.extend(files.map(|votes| (key, votes)));
    }
    println!("{} nodes, each by its own key and its own votes' files", nodes.len());
}

/// What the relays' bonds have.
fn values(node: &Test) -> Vec<Option<u64>> {
    let (forks, relays) = (lock(&node.forks), relays());
    let bonds = forks.state().bonds().registered();
    let of = |relay: &keys::Identity| bonds.iter().find(|(_, held)| held.name == keys::node_name(relay.key()));
    relays.iter().map(|relay| of(relay).map(|(_, held)| held.value)).collect()
}

/// The view that a wallet of the earlier release sealed after the block `top`, `who` being the miner or the owner of
/// the bonds.
fn opened_view(who: (&str, [u8; 32]), top: u64) -> wallet::Ledger {
    let sealed = std::fs::read(earlier(&format!("{}-{top}", who.0))).unwrap();
    let view = wallet::stored(&wallet::store_key(&who.1), wallet::Kept::View, &sealed).unwrap();
    wallet::Ledger::decode(wallet::Viewer::new(&who.1, 1), &view).unwrap()
}

const MINES: (&str, [u8; 32]) = ("miner", [9; 32]);
const OWNS: (&str, [u8; 32]) = ("owner", [4; 32]);

/// Has the views the earlier release left, and new ones, read from the node at `to` until each two come to the same.
fn reads_alike(node: &Test, to: SocketAddr, top: u64) {
    for who in [MINES, OWNS] {
        let mut fresh = wallet::Ledger::new(wallet::Viewer::new(&who.1, 1));
        fresh.t_addrs = vec![keys::t_address(&keys::transparent(&who.1, 0))];
        let mut views = [opened_view(who, top), fresh];
        assert!(views[0].end.height > 0 && views[0].end.height < top, "closed a while before the end");
        let begun = Instant::now();
        loop {
            for ledger in &mut views {
                follows(to, ledger, None, node.now()).0.unwrap();
            }
            if views[0].end.id == views[1].end.id {
                break;
            }
            assert!(begun.elapsed() < Duration::from_secs(600));
        }
        assert!(views[0].ran.is_some() && *views[0].encode() == *views[1].encode(), "{}", who.0);
        println!("{}: the same after {:?}", who.0, begun.elapsed());
    }
}

/// The contract the earlier release's chain has.
fn contract() -> keys::TAddr {
    std::fs::read(earlier("contract")).unwrap().try_into().unwrap()
}

fn kept(node: &Test) -> Vec<u8> {
    lock(&node.forks).state().contract(&contract()).unwrap().kept[&b"key"[..]].clone()
}

/// A call that has it keep `value`, paid with the largest coin of the `owner`'s view.
fn calls_it(node: &Test, owner: &wallet::Ledger, value: &[u8]) -> Tx {
    let (spender, back) = (keys::transparent(&OWNS.1, 0), keys::t_address(&keys::transparent(&OWNS.1, 0)));
    let coin = owner.public.iter().max_by_key(|coin| coin.value).unwrap();
    let long = |n: usize| u32::try_from(n).unwrap().to_le_bytes();
    let full = tx::Full {
        to: tx::To::At(contract()),
        words: [&long(3 + value.len())[..], &long(3), b"key", value, &long(136)].concat(),
        coins: 5_000,
        lays: 2 * tx::DEPOSIT,
        gives: vec![],
        back,
        least: (0, vec![]),
        until: u64::MAX,
        most: 5_000_000,
        names: [(contract(), [b"key".to_vec()].into())].into(),
    };
    let (nullifiers, outputs, proof) = (vec![], vec![], vec![]);
    let (pool, t_inputs) = (0, vec![tx::TInput { index: coin.index, ..input(&spender, coin.tx) }]);
    let t_outputs = vec![tx::TOutput { value: coin.value - full.coins - full.lays, t_addr: back }];
    let mut tx = Tx { pool, nullifiers, outputs, proof, t_inputs, t_outputs, full: Some(full), ..payment(node) };
    tx.fee = tx.floor();
    tx.t_outputs[0].value -= tx.fee;
    tx.t_inputs[0].signature = keys::t_sign(&spender, &tx.id(), [4; 32]).into();
    tx
}

/// Has the relays among `nodes`, all linked and at the last mined block, make blocks from there on: a call of the old
/// contract with an old coin and a payment of a note of the earlier release's blocks, both out of the views that it left
/// after the block `top`, are in blocks of theirs. The node at `to` is the last of `nodes`.
fn goes_past(nodes: &[Arc<Test>], to: SocketAddr, top: u64) {
    let (node, bonds) = (&nodes[4], values(&nodes[4]));
    until(|| at_least(nodes, RELAYS_FROM - 2));
    mines(&nodes[3], 1);
    within(3, || at_least(nodes, RELAYS_FROM));
    lists(node, 4);
    let mut views = [MINES, OWNS].map(|who| opened_view(who, top));
    for ledger in &mut views {
        follows(to, ledger, None, node.now()).0.unwrap();
        assert!(ledger.ran.is_some());
    }
    let [mut payer, owner] = views;
    payer.notes.retain(|(coin, _)| coin.height < top);
    let (call, pays) = (calls_it(node, &owner, b"past it"), pays_own(&mut payer, 60));
    for tx in [&call, &pays] {
        nodes[1].submit(Tx::decode(&tx.encode()).unwrap(), mempool::stamp(tx)).unwrap();
    }
    for tx in [&call, &pays] {
        within(3, || nodes.iter().all(|node| holds(node, tx).is_some()));
        assert_eq!(holds(node, tx).unwrap().header.difficulty, 0);
    }
    assert!(nodes.iter().all(|node| kept(node) == b"past it"));
    within(2, || nodes.iter().map(|node| lock(&node.forks).last().unwrap().at).collect::<BTreeSet<_>>().len() == 1);
    assert!(nodes.iter().all(|node| values(node) == bonds && lock(&node.wrongs).is_empty()), "nobody signed twice");
}

#[test]
#[ignore = "needs what an earlier release's nodes left, in the folder named by OLD_FILES"]
fn what_an_earlier_release_left_is_read_whole_whether_it_was_closed_or_cut_off() {
    for left in ["closed", "cut"] {
        for relay in 0..5 {
            let node = opens("earlier-whole", relay, &format!("{left}/{relay}"), 0);
            whole(&node, &folder("earlier-whole", relay), SHORT, SHORT - 1);
            assert_eq!(kept(&node), b"two");
            let (forks, votes) = (lock(&node.forks), lock(&node.votes));
            let at = |height: u64| forks.at(usize::try_from(height).unwrap()).unwrap();
            assert!((finals::FROM..SHORT).all(|height| votes.proof_of(&at(height)).is_some()), "each final one's");
            assert!(relay == 4 || !votes.unsure(), "it knows what it signed");
        }
    }
    // The last block was not whole on the disk: the one before is the last, and it comes again from a peer.
    let whole_one = opens("earlier-whole", 4, "cut/4", 0);
    let dir = lays("earlier-torn", 4, &earlier("cut/4"));
    let files = std::fs::read_dir(&dir).unwrap().map(|entry| entry.unwrap().path());
    let file = files.filter(|file| file.extension().is_some_and(|end| end == "blocks")).max().unwrap();
    let bytes = std::fs::read(&file).unwrap();
    std::fs::write(&file, &bytes[..bytes.len() - 10]).unwrap();
    let node = starts_there("earlier-torn", 4, 0);
    whole(&node, &dir, SHORT - 1, SHORT - 1);
    let block = {
        let forks = lock(&whole_one.forks);
        forks.block(&forks.state().tip()).unwrap()
    };
    assert_eq!(lock(&node.forks).add(&block, |_, _| [0; 32], now(), |_| true), Ok(true));
    whole(&node, &dir, SHORT, SHORT - 1);
    if RELAYS_FROM > LONG {
        for left in ["long-closed", "long-cut"] {
            let node = opens("earlier-whole-long", 4, left, 0);
            whole(&node, &folder("earlier-whole-long", 4), LONG, LONG - 2);
            assert_eq!(kept(&node), b"three");
        }
    }
}

/// Which relay the earlier release stopped between its two votes of a decision and the end of that one.
fn stopped() -> usize {
    let seed = std::fs::read(earlier("between").join("identity")).unwrap()[0];
    relays().iter().position(|relay| *relay.key() == *keys::Identity::new([seed; 32]).key()).unwrap()
}

/// The relay that the earlier release stopped between its two votes of a decision and the end of that one, started
/// again here, with three blocks of another branch, which is the heavier. Returns it, who votes there, and of the blocks
/// it is about the one it voted for and the other.
fn between(cut: bool) -> (Arc<Test>, Vec<usize>, [hash::Digest; 2]) {
    let relay = stopped();
    let dir = lays("earlier-between", relay, &earlier("between"));
    if cut {
        let files = torn("earlier-between", relay);
        FILES.iter().zip(&files).for_each(|(file, bytes)| std::fs::write(dir.join(file), bytes).unwrap());
    }
    let node = starts_there("earlier-between", relay, 0);
    node.set.store(dated(SHORT + 5), Relaxed);
    node.decided();
    assert!(!lock(&node.votes).unsure());
    let mut beside = State::decode(&std::fs::read(earlier(&format!("state-{}", SHORT - 1))).unwrap()).unwrap();
    let id = lock(&node.forks).at(usize::try_from(SHORT).unwrap()).unwrap();
    let others = [1, 2, 3].map(|late| {
        let mut b = next(&beside, vec![], dated(beside.height()) + late);
        b.header.last = lock(&node.forks).last().unwrap().at.1;
        beside.apply(&b, &[0; 32], now(), |_| true, &state::Machine::here()).unwrap();
        lock(&node.forks).add(&b, |_, _| [0; 32], node.now(), |_| true).unwrap();
        b.header.id()
    });
    assert_eq!(lock(&node.forks).state().tip(), others[2], "the heavier one");
    let order = order(&node);
    assert_eq!((order[1], stood(&node).0), (relay, SHORT - 1));
    (node, order, [id, others[0]])
}

/// Prints where `node`, a relay started at `begun`, stands: its chain, its decision, what it said in it, its links.
fn stands_at(node: &Test, what: &str, begun: Instant) {
    let (own, links) = (own(node), lock(&node.voting).len());
    let (forks, votes) = (lock(&node.forks), lock(&node.votes));
    let (top, last, after) = (forks.state().height() - 1, forks.last().unwrap().at.0, votes.after().0);
    let round = votes.decision().map(finality::Decision::round);
    println!(
        "{:?} after its start, {what}: its last block {top}, the last final one {last}, decides after {after} in round \
         {round:?}, knows what it signed: {}, said {own:?}, {links} links",
        begun.elapsed(),
        !votes.unsure()
    );
}

/// Waits as [`until_says`] does, and prints where the relay stood before it and after.
fn comes_to_say(node: &Test, (what, begun): (&str, Instant), round: u32, said: Said) {
    stands_at(node, &format!("before {what}"), begun);
    let waited = Instant::now();
    while !own(node).contains(&(round, said)) {
        node.decided();
        if waited.elapsed() > Duration::from_secs(30) {
            stands_at(node, &format!("30 s in vain for {what}"), begun);
            panic!("{what}: not said in the round {round}: {said:?}");
        }
        thread::sleep(Duration::from_millis(10));
    }
    stands_at(node, what, begun);
}

/// The votes a relay gave under the earlier release bind it here: it signs none against them, on whatever chain it is,
/// makes its block final with the others and votes in the next decision. Where the later of its two files is not whole
/// it goes by the earlier one and on, and only the first vote binds it. A vote is on the disk before anybody is sent it,
/// so a stop leaves such a file only of a vote nobody has seen; of one that was sent, only a disk damaged since does.
#[test]
#[ignore = "needs what an earlier release's nodes left, in the folder named by OLD_FILES"]
fn a_relay_that_an_earlier_release_stopped_between_two_votes_signs_nothing_against_them_and_votes_on() {
    for cut in [false, true] {
        println!("its later file {}", if cut { "torn" } else { "whole" });
        let begun = Instant::now();
        let (node, order, [id, other]) = between(cut);
        let (first, second) = (Said::First(Some(id), None), Said::Second(Some(id)));
        let both = [(0, first), (0, second)];
        assert_eq!(own(&node), both[..if cut { 1 } else { 2 }]);
        stands_at(&node, "with its files read", begun);
        listened(&node);
        // Two rounds on the other block is proposed: one that gave the second vote is bound, the other is free. Of a round
        // beyond the next a relay keeps no proposal, so it comes once two others are there.
        comes_to(&node, [order[0], order[3]], 2);
        hears_in(&node, order[2], 2, Said::Proposal(other, None));
        comes_to_say(&node, ("its first vote two rounds on", begun), 2, Said::First(cut.then_some(other), None));
        let against = |(round, said): &(u32, Said)| *round == 0 && said.block().is_some_and(|block| block != id);
        assert!(!own(&node).iter().any(against));
        drop(node);

        let begun = Instant::now();
        let (node, order, _) = between(cut);
        for (by, said) in [(order[0], first), (order[2], first), (order[0], Said::Proposal(id, None))] {
            hears(&node, by, said);
        }
        listened(&node);
        comes_to_say(&node, ("its second vote", begun), 0, second);
        assert_eq!(own(&node), both);
        for by in [order[0], order[2]] {
            hears(&node, by, second);
        }
        until(|| last(&node) == Some(SHORT));
        assert_eq!(stood(&node).1, id, "on the chain it left");

        // The next decision, on the block after that one.
        let mut state = lock(&node.forks).state().clone();
        assert_eq!(state.height(), SHORT + 2);
        let next_one = state.tip();
        adds(&mut state, vec![], std::slice::from_ref(&node));
        node.decided();
        let me = order[1];
        let others: Vec<usize> = self::order(&node).into_iter().filter(|by| *by != me).collect();
        if self::order(&node)[0] != me {
            hears(&node, others[0], Said::Proposal(next_one, None));
        }
        others[..2].iter().for_each(|by| hears(&node, *by, Said::First(Some(next_one), None)));
        comes_to_say(&node, ("its second vote on the next block", begun), 0, Said::Second(Some(next_one)));
        others[..2].iter().for_each(|by| hears(&node, *by, Said::Second(Some(next_one))));
        until(|| last(&node) == Some(SHORT + 1));
        stands_at(&node, "the next final block", begun);
        assert!(lock(&node.wrongs).is_empty());
    }
}

/// Of the four relays two were stopped after their first vote of a block, one after its second and one before any. That
/// block is final with them all, nobody signs twice, and with their links there they make the blocks from the height on.
#[test]
#[ignore = "needs what an earlier release's nodes left, in the folder named by OLD_FILES"]
fn relays_go_on_from_the_folders_an_earlier_release_left_and_make_the_blocks() {
    needs(false);
    // Later than each relay's last notice: it signs none that is not newer.
    let clock = clock(dated(SHORT + 6));
    let left = |relay: usize| {
        let voted = format!("voted/{relay}");
        let how = if relay < 2 { "cut" } else { "closed" };
        if earlier(&voted).exists() { voted } else { format!("{how}/{relay}") }
    };
    assert_eq!(std::fs::read_dir(earlier("voted")).unwrap().count(), 3, "three gave votes before they were stopped");
    let nodes: Vec<_> = (0..5).map(|relay| opens("earlier-on", relay, &left(relay), clock)).collect();
    each_by_its_own("earlier-on", &nodes);
    let (bound, short) = (&nodes[stopped()], usize::try_from(SHORT).unwrap());
    let mut state = lock(&bound.forks).state().clone();
    let voted = lock(&bound.forks).at(short).unwrap();
    for node in &nodes {
        node.decided();
    }
    let (order, first) = (order(bound), Said::First(Some(voted), None));
    let gave = [vec![Said::Proposal(voted, None), first], vec![first, Said::Second(Some(voted))], vec![first], vec![]];
    for (relay, gave) in order.iter().zip(gave) {
        assert!(own(&nodes[*relay]).into_iter().eq(gave.into_iter().map(|said| (0, said))), "{relay}");
    }
    assert!(!earlier(&format!("voted/{}", order[3])).exists(), "the last of them gave none");
    let places = run(&nodes);
    // Three of them have a block more than the others, which take it from them.
    let top = state.tip();
    until(|| nodes.iter().all(|node| lock(&node.forks).state().tip() == top));
    let links = brings_links(&state);
    adds(&mut state, links, &nodes);
    mines(&nodes[4], usize::try_from(RELAYS_FROM - state.height()).unwrap());
    goes_past(&nodes, places[4], SHORT);
    assert!(nodes.iter().all(|node| lock(&node.forks).at(short) == Some(voted)), "what it voted for is final");
    each_by_its_own("earlier-on", &nodes);
    reads_alike(&nodes[4], places[4], SHORT);
    assert!((0..4).all(|relay| !folder("earlier-on", relay).join("wrongs").exists()));
    assert!(!nodes.iter().any(|node| lock(&node.votes).unsure()));
    let aside = |relay| FILES.iter().any(|file| folder("earlier-on", relay).join(file).with_extension("old").exists());
    assert!(!(0..4).any(aside), "a relay put its votes' files aside");
    println!("none of them took its file for an old copy");
}

/// The chain that went on alone has a second and a third pool, a stop, a bond that came back under short terms and one
/// that is posted under them. It goes on by empty blocks to a height long after, and the four relays, each from a copy
/// of its folder with the key and the votes' files that the earlier release left it, make the blocks from there on.
#[test]
#[ignore = "needs what an earlier release's nodes left, in the folder named by OLD_FILES, and a height long after"]
fn a_long_chain_an_earlier_release_left_goes_on_past_a_height_long_after() {
    needs(true);
    let (name, relays) = ("earlier-long", relays());
    lays(name, 4, &earlier("long-cut"));
    let archive = |clock: i64| {
        let (work, ok) = ((|_, _| [0; 32]) as Work, (|_| true) as ProofOk);
        let node = starts(Node::open(&folder(name, 4), true, Machine::here(), work, ok).unwrap(), None, clock);
        knows(&node);
        Arc::new(node)
    };
    let alone = [archive(0)];
    whole(&alone[0], &folder(name, 4), LONG, LONG - 2);
    let mut state = lock(&alone[0].forks).state().clone();
    let from = state.blocks();
    let given = state.bonds().iter().max_by_key(|(_, held)| held.since).map(|(at, _)| *at).unwrap();
    let begun = Instant::now();
    while state.blocks() < RELAYS_FROM {
        let height = state.height();
        let txs = match height {
            655 => vec![changes(&state, (given, money::COIN), Bond::Leave(given))],
            _ if height == money::LINKS_FROM + 1 => brings_links(&state),
            _ => vec![],
        };
        alone[0].set.store(dated(height + 3), Relaxed);
        adds(&mut state, txs, &alone);
        if height.is_multiple_of(100) || height == RELAYS_FROM - 2 {
            let signed = super::super::proven(&alone[0], height, &relays.iter().collect::<Vec<_>>());
            alone[0].proves(&signed, "127.0.0.1:9".parse().unwrap()).unwrap();
            assert_eq!(last(&alone[0]), Some(height));
        }
        assert!(height != 740 || state.bonds().get(&given).is_none(), "had back two periods after its end");
    }
    println!("{} blocks, all but two empty, in {:?}", state.blocks() - from, begun.elapsed());
    alone[0].stop().unwrap();
    drop(alone);
    let clock = clock(dated(RELAYS_FROM - 1));
    let relay = |relay: usize| {
        let dir = lays(name, relay, &folder(name, 4));
        for file in ["identity", FILES[0], FILES[1]] {
            std::fs::copy(earlier(&format!("closed/{relay}")).join(file), dir.join(file)).unwrap();
        }
        starts_there(name, relay, clock)
    };
    let mut nodes: Vec<_> = (0..4).map(relay).collect();
    nodes.push(archive(clock));
    each_by_its_own(name, &nodes);
    let places = run(&nodes);
    goes_past(&nodes, places[4], LONG);
    each_by_its_own(name, &nodes);
    println!("past the height after {:?}", begun.elapsed());
    reads_alike(&nodes[4], places[4], LONG);
    println!("the wallets after {:?}", begun.elapsed());
}
