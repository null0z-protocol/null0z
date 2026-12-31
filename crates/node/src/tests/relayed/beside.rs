//! A relay that the files `ours` of the others leave out, once relays make the blocks: with too few coins to change a
//! count of votes it has its turns, and they pass by. With the test network's numbers alone, as every test of relays
//! that make blocks here.

use super::*;

/// The bonds of the four relays, in times the least one: the last is left out.
const TIMES: [u64; 4] = [5, 5, 1, 1];

/// The chain that ends in the anchor, with those bonds.
static BLOCKS: LazyLock<Vec<Block>> = LazyLock::new(|| chain_of(false, TIMES));

/// Ends the decision `node` is at by the proof `shows`, whose block it has, as if its own votes had come to that: given
/// to a relay as a proof, its own vote in it would show that its file is an old copy, and it would vote no more.
fn over(node: &Test, shows: &Final) {
    let (mut forks, mut votes) = (lock(&node.forks), lock(&node.votes));
    votes.holds(shows.clone());
    let marked = forks.finish(&shows.block, &shows.encode(), finals::BACK, node.now(), |_| true);
    assert!(matches!(marked, Ok(forks::Finished::Final(_))), "{marked:?}");
    drop(node.named(&mut forks, &mut votes));
}

/// Whether the first three relays of the test `name` still go by the files of their votes.
fn vote(name: &str) -> bool {
    let has = |relay, file: &str| folder(name, relay).join(file).exists();
    (0..3).all(|relay| has(relay, "votes") && !has(relay, "votes.old") && !has(relay, "votes2.old"))
}

/// The three whose files name each other, in a decision in which the fourth has the first turn, and a node that is no
/// relay. The decisions before that ended by hand, each with a block that settles a place. No place is open.
fn at_its_turn(name: &str) -> Vec<Arc<Test>> {
    let mut nodes = begun_on(name, 0, &BLOCKS);
    nodes.remove(3);
    let names = relays().map(|relay| keys::node_name(relay.key()));
    for node in &nodes {
        *lock(&node.ours) = node.relay.is_some().then(|| Ours::naming(names[..3].iter().copied()));
        node.set.store(anchor() + 2, Relaxed);
        knows(node);
        decides(node, &BLOCKS[BLOCKS.len() - 1].header.id());
    }
    let mut time = anchor() + 2;
    while order(&nodes[0])[0] != 3 {
        let (place, _) = drawn(&nodes[0]);
        assert!(place < 200, "the draw never gives it the first turn");
        time = lock(&nodes[0].forks).state().course().unwrap().anchor().due(place).next_multiple_of(TURN);
        for node in &nodes {
            node.set.store(time, Relaxed);
        }
        let b = makes(&nodes[0], &[], None);
        let shows = proof(lock(&nodes[0].votes).after(), b.header.id(), &relays()[..3]);
        for node in &nodes {
            proposes(node, copy(&b));
            over(node, &shows);
        }
    }
    for node in &nodes {
        node.set.store(time + TURN, Relaxed);
    }
    nodes
}

/// In the first turn of a decision it proposes a block of its own that two of the three have and would take of another,
/// or nothing. None of them votes for that. The next of their own makes the block, in a sixth of the time after which
/// mined ones would carry the payments, and what the fourth proposed is on no chain.
#[test]
fn the_turn_of_a_relay_beside_the_others_passes_by_and_the_next_of_theirs_makes_the_block() {
    for shows in [true, false] {
        let name = if shows { "beside-shows" } else { "beside-silent" };
        let nodes = at_its_turn(name);
        assert!(vote(name));
        let (ours, order) = (&nodes[..3], order(&nodes[0]));
        let number = lock(&nodes[0].forks).last().unwrap().at.0 + 1;
        let (time, waits) = (nodes[0].now(), pays(&nodes[0], 1));
        for node in &nodes {
            told(node, &waits);
        }
        let its = makes(&nodes[3], &[&waits], None);
        let id = its.header.id();
        for node in ours[..2].iter().filter(|_| shows) {
            proposes(node, copy(&its));
            hears(node, 3, Said::Proposal(id, None));
            hears(node, 3, Said::First(Some(id), None));
            assert!(takes(node, &id), "a good one");
        }
        for node in ours {
            node.makes();
            until(|| {
                node.decided();
                own(node).contains(&(0, Said::First(None, None)))
            });
            assert!(own(node).iter().all(|(_, said)| said.block() != Some(id)), "{:?}", own(node));
        }

        // Their clocks go on as this computer's does.
        let start = Instant::now();
        run(ours);
        until(|| {
            for node in ours {
                node.set.store(time + start.elapsed().as_secs(), Relaxed);
            }
            at_least(ours, number)
        });
        for node in ours {
            let forks = lock(&node.forks);
            let chain: Vec<_> = (0..).map_while(|number| forks.at(number)).collect();
            assert!(!chain.contains(&id), "it is on no chain");
            let b = forks.light(&chain[usize::try_from(number).unwrap()]).unwrap();
            let by = order[usize::try_from(b.round).unwrap() % order.len()];
            assert!(b.header.difficulty == 0 && by != 3, "relay {by} made it, in round {}", b.round);
            assert!(b.txs.iter().map(Tx::id).eq([waits.id()]));
            let took = b.header.time - time;
            assert!(took < turns::ALONE / 6, "{took} seconds");
        }
        assert!(vote(name), "none has put its votes aside");
    }
}
