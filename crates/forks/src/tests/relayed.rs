//! The mined chain beside the final one, with the feature `relay-blocks` alone: elsewhere no height is named from which
//! relays make the blocks.

use super::*;
use money::RELAYS_FROM;

/// Seconds after the anchor's time, that of the last block before relays make them.
fn at(seconds: u64) -> u64 {
    chain::GENESIS_TIME + (RELAYS_FROM - 1) * chain::TARGET + seconds
}

/// A node whose chain ends in the anchor, which is final.
fn begun(name: &str) -> (PathBuf, Forks) {
    let dir = dir(name);
    let (mut forks, state) = start(&dir, usize::try_from(RELAYS_FROM).unwrap());
    assert_eq!(finish(&mut forks, &state.tip()), Ok(Finished::Final(false)));
    (dir, forks)
}

/// A block of `time` that names `last`, with nothing in it.
fn blank(time: u64, last: Digest) -> Block {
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
    Block { header, coinbase, reports: vec![], wrongs: vec![], txs: vec![], merge: vec![], results: vec![], link: None }
}

/// A relay's block on the last block of `state` that names the mined block `last`.
fn relay(state: &State, time: u64, last: Digest) -> Block {
    let mut b = blank(time, last);
    state.clone().completes(&mut b, &Machine::here()).unwrap();
    b
}

/// A mined block on `prev` that carries its reward alone and names the final block `last`.
fn ticket(forks: &Forks, prev: Digest, last: Digest, time: u64) -> Block {
    let (mut b, end) = (blank(time, last), forks.end(&prev).unwrap());
    b.coinbase = coinbase::pay(end.height, &[(MINER.clone(), money::reward(end.height))], [1; 32]);
    (b.header.height, b.header.prev, b.header.difficulty) = (end.height, prev, end.difficulty(time));
    b.header.txs = b.txs_root();
    b
}

/// One that carries payments again, on the node's active chain, told apart by `nonce`.
fn back(forks: &Forks, prev: Digest, last: Digest, time: u64, nonce: u64) -> Block {
    let mut b = ticket(forks, prev, last, time);
    b.header.nonce = nonce;
    forks.state().clone().completes(&mut b, &Machine::here()).unwrap();
    b
}

fn takes(b: &Block, forks: &mut Forks) -> Result<bool, Refused> {
    add(forks, b)
}

fn propose(b: &Block, forks: &mut Forks) -> Result<(), Refused> {
    forks.proposed(b, NOW, |_| true, |_| {})
}

/// Makes the relay's block `b` final.
fn vote(b: &Block, forks: &mut Forks) -> Digest {
    let id = b.header.id();
    assert_eq!(propose(b, forks), Ok(()));
    assert_eq!(finish(forks, &id), Ok(Finished::Final(true)));
    id
}

/// Adds `count` tickets that name `last` on the node's mined chain, a second apart from `time` on.
fn tickets(forks: &mut Forks, count: u64, last: Digest, time: u64) -> Vec<Digest> {
    let one = |n| {
        let b = ticket(forks, forks.mined_tip().unwrap(), last, time + n);
        assert_eq!(add(forks, &b), Ok(true));
        b.header.id()
    };
    (0..count).map(one).collect()
}

#[test]
fn relays_blocks_go_on_beside_the_mined_chain_and_take_its_rewards_in() {
    let (dir, mut forks) = begun("beside");
    let anchor = forks.state().tip();
    let mined = tickets(&mut forks, 8, anchor, at(1));
    assert_eq!((forks.mined(), forks.mined_tip(), forks.state().tip()), (RELAYS_FROM + 8, Some(mined[7]), anchor));
    assert_eq!(forks.ripest(), Some(mined[1]), "with six on it");

    let (first, other) = (relay(forks.state(), at(3), mined[1]), relay(forks.state(), at(3), anchor));
    let (id, before) = (first.header.id(), forks.state().clone());
    assert_eq!(add(&mut forks, &first), Err(Refused::Header), "not without a voter's word");
    assert_eq!((propose(&first, &mut forks), propose(&other, &mut forks)), (Ok(()), Ok(())));
    assert!(*forks.state() == before && forks.good(&id) && forks.good(&other.header.id()), "checked and no more");
    assert!(forks.ripe(&id) && forks.ripe(&other.header.id()));
    let early = relay(forks.state(), at(3), mined[2]);
    assert!(propose(&early, &mut forks) == Ok(()) && !forks.ripe(&early.header.id()), "five on it");
    assert_eq!(propose(&relay(forks.state(), at(3), [7; 64]), &mut forks), Err(Refused::Last));

    assert_eq!(finish(&mut forks, &id), Ok(Finished::Final(true)));
    assert_eq!(finish(&mut forks, &other.header.id()), Ok(Finished::Not), "one after the anchor");
    assert_eq!((forks.state().tip(), forks.at(80), forks.last().unwrap().at), (id, Some(id), (RELAYS_FROM, id)));
    assert_eq!(forks.state().course().unwrap().mined(), (RELAYS_FROM + 1, mined[1]));
    assert_eq!((forks.mined_tip(), forks.voters(&id, 0)), (Some(mined[7]), Some(vec![])));
    let below = relay(forks.state(), at(4), mined[0]);
    assert_eq!(propose(&below, &mut forks), Err(Refused::Header), "it names none lower than the one before");

    // Kept in the snapshot, and in the block files after it.
    forks.save().unwrap();
    let second = vote(&relay(forks.state(), at(30), mined[1]), &mut forks);
    let more = tickets(&mut forks, 2, second, at(31));
    let third = vote(&relay(forks.state(), at(33), mined[3]), &mut forks);
    let (ours, last) = (forks.state().clone(), forks.last().cloned());
    drop(forks);
    let mut forks = open(&dir);
    assert!(*forks.state() == ours && forks.last() == last.as_ref() && forks.state().tip() == third);
    assert_eq!((forks.mined_tip(), forks.mined()), (Some(more[1]), RELAYS_FROM + 10));
    vote(&relay(forks.state(), at(34), mined[3]), &mut forks);
    assert_eq!(forks.after(&[mined[7]], 9).len(), 2, "a peer is given the mined chain's headers");
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn a_mined_block_that_a_release_names_stops_no_relay_s_block_that_took_it_in_or_is_yet_to() {
    let (dir, mut forks) = begun("named");
    let anchor = forks.state().tip();
    let mined = tickets(&mut forks, 9, anchor, at(1));
    forks.named = Some((RELAYS_FROM + 1, mined[1]));
    // Their numbers pass its height before they take it in, and after.
    for (n, last) in (3..).zip([anchor, anchor, anchor, mined[1], mined[2]]) {
        vote(&relay(forks.state(), at(n), last), &mut forks);
    }
    // None is made final on a chain without it.
    forks.named = Some((RELAYS_FROM + 2, mined[1]));
    let next = relay(forks.state(), at(9), mined[2]);
    assert_eq!(propose(&next, &mut forks), Ok(()));
    assert_eq!(finish(&mut forks, &next.header.id()), Ok(Finished::Not));
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn a_mined_block_beside_the_final_chain_is_judged_by_its_header_its_reward_and_what_it_names() {
    let (dir, mut forks) = begun("ticket");
    let anchor = forks.state().tip();
    let mined = tickets(&mut forks, 7, anchor, at(1));
    let top = mined[6];
    let next = relay(forks.state(), at(8), mined[0]);
    let id = next.header.id();
    let named = ticket(&forks, top, id, at(9));
    assert_eq!(add(&mut forks, &named), Err(Refused::Last), "not known");
    assert_eq!(propose(&next, &mut forks), Ok(()));
    assert_eq!(add(&mut forks, &named), Err(Refused::Last), "known and not final");
    assert_eq!(finish(&mut forks, &id), Ok(Finished::Final(true)));
    assert_eq!(add(&mut forks, &named), Ok(true));
    let after = named.header.id();
    assert_eq!(takes(&ticket(&forks, after, anchor, at(10)), &mut forks), Err(Refused::Header), "an older one");
    assert_eq!(takes(&ticket(&forks, anchor, id, at(10)), &mut forks), Err(Refused::Header), "not what that took in");
    let with = |change: fn(&mut Block)| {
        let mut b = ticket(&forks, after, id, at(10));
        change(&mut b);
        b.header.txs = b.txs_root();
        b
    };
    let greedy = with(|b| {
        let (height, pays) = (b.header.height, money::reward(b.header.height) + 1);
        b.coinbase = coinbase::pay(height, &[(MINER.clone(), pays)], [1; 32]);
    });
    let (stated, late) = (with(|b| b.header.state = [1; 64]), with(|b| b.header.height += 1));
    assert_eq!(add(&mut forks, &greedy), Err(Refused::Invalid(Reject::Coinbase)));
    assert_eq!(add(&mut forks, &stated), Err(Refused::Invalid(Reject::State)));
    assert_eq!(add(&mut forks, &late), Err(Refused::Header));
    // One that leaves what a final block took in is kept, whatever its work, and never this node's.
    let mut tip = anchor;
    for n in 0..12 {
        let b = ticket(&forks, tip, anchor, at(20 + n));
        assert_eq!(add(&mut forks, &b), Ok(false));
        tip = b.header.id();
    }
    assert_eq!(forks.mined_tip(), Some(after));
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn mined_blocks_carry_payments_again_after_an_hour_without_a_final_one_and_no_more_once_there_is_one() {
    let ((dir, mut forks), (away, mut other)) = (begun("back"), begun("back-other"));
    let anchor = forks.state().tip();
    let only = ticket(&forks, anchor, anchor, at(1));
    let final_one = relay(forks.state(), at(2), anchor);
    let (id, hour) = (final_one.header.id(), 2 + turns::ALONE);
    for node in [&mut forks, &mut other] {
        assert_eq!(add(node, &only), Ok(true));
        vote(&final_one, node);
    }
    let quiet = forks.state().clone();
    let mine = |forks: &mut Forks, time, nonce| {
        let b = back(forks, forks.mined_tip().unwrap(), id, at(time), nonce);
        assert_eq!(add(forks, &b), Ok(true));
        assert_eq!(forks.state().tip(), b.header.id(), "it runs");
        b
    };
    let ours = [mine(&mut forks, hour, 0), mine(&mut forks, hour + 5, 0)];
    assert_eq!(forks.state().blocks(), RELAYS_FROM + 3);
    assert_eq!(
        forks.state().course().unwrap().mined(),
        (RELAYS_FROM + 2, ours[1].header.id()),
        "with the ticket's reward"
    );
    // The most work decides among them, as below.
    let theirs = [0, 5, 10].map(|more| mine(&mut other, hour + more, 1));
    let taken: Vec<_> = theirs.iter().map(|b| add(&mut forks, b)).collect();
    assert_eq!(taken, [Ok(false), Ok(false), Ok(true)]);
    assert!(forks.state() == other.state());

    // One of them made final, and a relay's block on it, made before the others came.
    let middle = theirs[1].header.id();
    assert_eq!(finish(&mut other, &middle), Ok(Finished::Final(false)));
    assert_eq!(other.last().unwrap().at, (RELAYS_FROM + 2, middle));
    drop(other);
    fs::remove_dir_all(&away).unwrap();

    // Or a relay's block on the last final one: then they are taken off, and only their rewards come in later.
    let next = relay(&quiet, at(hour + 12), anchor);
    assert_eq!(propose(&next, &mut forks), Ok(()));
    assert!(forks.checked(&next.header.id()) && forks.state().tip() == theirs[2].header.id(), "tried, and put back");
    assert_eq!(finish(&mut forks, &next.header.id()), Ok(Finished::Final(true)));
    assert_eq!((forks.state().tip(), forks.state().blocks()), (next.header.id(), RELAYS_FROM + 2));
    assert_eq!(forks.mined_tip(), Some(theirs[2].header.id()), "still the mined chain's end");
    let again = tickets(&mut forks, 1, next.header.id(), at(hour + 13));
    let third = vote(&relay(forks.state(), at(hour + 14), theirs[1].header.id()), &mut forks);
    assert_eq!(forks.state().course().unwrap().mined().0, RELAYS_FROM + 2);
    let ours = forks.state().clone();
    drop(forks);
    let forks = open(&dir);
    assert!(*forks.state() == ours && forks.state().tip() == third && forks.mined_tip() == again.last().copied());
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn a_relay_s_block_that_leaves_this_node_s_chain_too_far_back_is_not_made_final_by_itself() {
    let (dir, mut forks) = begun("back-deep");
    forks.archive = true; // the others keep fewer blocks here than a change over may give up
    let anchor = forks.state().tip();
    let last = vote(&relay(forks.state(), at(2), anchor), &mut forks);
    let next = relay(forks.state(), at(4), anchor);
    assert_eq!(propose(&next, &mut forks), Ok(()));
    let id = next.header.id();
    assert_eq!(forks.against(&id), Some(0));
    for n in 0..=DEEPEST {
        let time = at(2 + turns::ALONE + 5 * n);
        let b = back(&forks, forks.mined_tip().unwrap(), last, time, 0);
        assert_eq!(add(&mut forks, &b), Ok(true));
    }
    let ours = forks.state().clone();
    assert_eq!(forks.against(&id), Some(DEEPEST + 1));
    assert_eq!(finish(&mut forks, &id), Ok(Finished::Deep));
    assert!(*forks.state() == ours && forks.last().unwrap().at.1 == last);
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn a_mined_block_whose_payments_break_a_rule_is_left_until_a_final_one_settles_that_they_never_run() {
    let (dir, mut forks) = begun("back-bad");
    let (anchor, quiet) = (forks.state().tip(), forks.state().clone());
    let mut bad = back(&forks, anchor, anchor, at(turns::ALONE), 0);
    bad.header.state = [1; 64];
    assert_eq!(add(&mut forks, &bad), Err(Refused::Invalid(Reject::State)));
    assert_eq!((forks.state().tip(), forks.mined_tip()), (anchor, Some(anchor)));
    let more = ticket(&forks, bad.header.id(), anchor, at(turns::ALONE + 1));
    let mut more = Block { header: Header { tree: [2; 64], ..more.header }, ..more };
    more.header.txs = more.txs_root();
    assert_eq!(add(&mut forks, &more), Ok(false), "nor one on it");
    let honest = back(&forks, anchor, anchor, at(turns::ALONE), 1);
    assert_eq!(add(&mut forks, &honest), Ok(true));
    // A node that starts again finds that out again, and goes to the honest one though it has less work.
    drop(forks);
    let mut forks = open(&dir);
    assert_eq!((forks.state().tip(), forks.mined_tip()), (honest.header.id(), Some(honest.header.id())));
    let next = relay(&quiet, at(turns::ALONE + 2), anchor);
    vote(&next, &mut forks);
    assert_eq!(forks.mined_tip(), Some(more.header.id()), "the most work, and its rewards are right");
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn the_most_work_decides_which_block_is_the_anchor_until_the_votes_have() {
    let dir = dir("anchors");
    let (mut forks, state) = start(&dir, usize::try_from(RELAYS_FROM - 1).unwrap());
    let last = state.tip();
    assert_eq!(finish(&mut forks, &last), Ok(Finished::Final(false)));
    let (ours, theirs) = (block(&state, 0, 0), block(&state, 1, 0));
    let on = |forks: &Forks, block: &Block, count: u64| {
        let mut chain = vec![];
        let mut end = forks.end(&block.header.id()).unwrap();
        for n in 1..=count {
            let mut b = ticket(forks, last, last, at(n));
            (b.header.height, b.header.prev, b.header.difficulty) = (end.height, end.id, end.difficulty(at(n)));
            b.coinbase = coinbase::pay(end.height, &[(MINER.clone(), money::reward(end.height))], [1; 32]);
            b.header.txs = b.txs_root();
            assert!(end.push(&b.header, NOW));
            chain.push(b);
        }
        chain
    };
    assert_eq!((add(&mut forks, &ours), add(&mut forks, &theirs)), (Ok(true), Ok(false)));
    for b in &on(&forks, &ours, 2) {
        assert_eq!(add(&mut forks, b), Ok(true));
    }
    let more = on(&forks, &theirs, 3);
    let taken: Vec<_> = more.iter().map(|b| add(&mut forks, b)).collect();
    assert_eq!(taken, [Ok(false), Ok(false), Ok(true)]);
    assert_eq!((forks.state().tip(), forks.mined()), (theirs.header.id(), RELAYS_FROM + 3));
    // The votes for the other one: its mined chain comes back with it.
    assert_eq!(finish(&mut forks, &ours.header.id()), Ok(Finished::Final(true)));
    assert_eq!((forks.state().tip(), forks.mined()), (ours.header.id(), RELAYS_FROM + 2));
    assert_eq!(finish(&mut forks, &theirs.header.id()), Ok(Finished::Not));
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn a_node_that_knows_no_final_block_goes_on_as_before_relays_made_them() {
    let dir = dir("none-final");
    let (mut forks, _) = start(&dir, usize::try_from(RELAYS_FROM).unwrap());
    for n in 1..=3 {
        let b = back(&forks, forks.mined_tip().unwrap(), [0; 64], at(5 * n), 0);
        assert_eq!(add(&mut forks, &b), Ok(true));
    }
    assert_eq!(forks.state().blocks(), RELAYS_FROM + 3);
    let ours = forks.state().clone();
    drop(forks);
    assert!(*open(&dir).state() == ours);
    fs::remove_dir_all(&dir).unwrap();
}
