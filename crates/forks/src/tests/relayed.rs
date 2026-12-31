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
    Block {
        header,
        coinbase,
        reports: vec![],
        wrongs: vec![],
        txs: vec![],
        merge: vec![],
        results: vec![],
        link: None,
        round: 0,
    }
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

/// A node no decision waits for writes a final block of the relays' down without its proof, and still has that to show;
/// a stop writes it too. A relay writes it with each.
#[test]
fn a_final_blocks_proof_is_written_by_a_relay_and_at_a_stop() {
    let (dir, mut forks) = begun("alone");
    let anchor = forks.state().tip();
    let mined = tickets(&mut forks, 8, anchor, at(1));
    let kept = || last(&dir).unwrap().unwrap().proof;
    for (time, alone) in [(3, true), (4, false), (5, true)] {
        forks.marks_alone(alone);
        let block = vote(&relay(forks.state(), at(time), mined[1]), &mut forks);
        let last = forks.last().unwrap();
        assert!(last.at.1 == block && !last.proof.is_empty(), "to show");
        assert_eq!(kept() == last.proof, !alone);
    }
    assert_eq!(last(&dir).unwrap().unwrap().at, forks.last().unwrap().at, "final all the same");
    forks.save().unwrap();
    assert_eq!(kept(), forks.last().unwrap().proof);
    fs::remove_dir_all(&dir).unwrap();
}

/// A node that was cut off has the last final block without its proof. It takes one for that block alone, by its height
/// and its ID, and none in the place of one that is here; a stop writes it.
#[test]
fn a_proof_is_taken_for_the_last_final_block_alone_and_where_none_is_here() {
    let (dir, mut forks) = begun("regains");
    let anchor = forks.state().tip();
    let mined = tickets(&mut forks, 8, anchor, at(1));
    forks.marks_alone(true);
    let [first, second] = [3, 4].map(|time| vote(&relay(forks.state(), at(time), mined[1]), &mut forks));
    drop(forks);
    let mut forks = open(&dir);
    let bare = forks.last().unwrap().clone();
    let number = bare.at.0;
    assert!(bare.at.1 == second && bare.proof.is_empty());
    for other in [(number - 1, first), (number, first), (number + 1, second)] {
        forks.regains(other, b"another block's");
        assert_eq!(forks.last(), Some(&bare));
    }
    let shown = Last { proof: b"its own".to_vec(), ..bare.clone() };
    for proof in [&shown.proof[..], b"a later one"] {
        forks.regains(bare.at, proof);
        assert_eq!(forks.last(), Some(&shown));
    }
    assert_eq!(last(&dir).unwrap(), Some(bare), "nothing is written for it");
    forks.save().unwrap();
    assert_eq!(last(&dir).unwrap(), Some(shown));
    fs::remove_dir_all(&dir).unwrap();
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
fn headers_of_final_blocks_on_both_chains_go_to_the_files_and_are_read_back() {
    let (dir, mut forks) = begun("settled");
    let (mut last, mut time, mut ran) = (forks.state().tip(), 0, vec![]);
    for round in 1..=40 {
        time += chain::TARGET;
        if round == 10 {
            // One that carries payments again is on both chains.
            time += turns::ALONE;
            let b = back(&forks, forks.mined_tip().unwrap(), last, at(time), 0);
            last = b.header.id();
            assert_eq!((add(&mut forks, &b), finish(&mut forks, &last)), (Ok(true), Ok(Finished::Final(false))));
        } else {
            tickets(&mut forks, 1, last, at(time));
            last = vote(&relay(forks.state(), at(time + 1), forks.ripest().unwrap()), &mut forks);
        }
        ran.insert(0, last);
    }
    forks.save().unwrap();
    let of = |forks: &Forks| {
        let ids = |headers: Vec<Header>| headers.iter().map(Header::id).collect::<Vec<_>>();
        (ids(forks.ran(&forks.last().unwrap().at.1, 100)), ids(forks.after(&[], 1_000)), forks.mined_tip())
    };
    let ours = (forks.state().clone(), of(&forks));
    assert_eq!((&ours.1.0, ours.1.1.len() as u64), (&ran, RELAYS_FROM + 40));
    let settled = |forks: &Forks| (forks.active.settled(), forks.tickets.settled());
    let before = settled(&forks);
    assert!(before.0 as u64 > RELAYS_FROM + 10 && before.1 > 10, "with the one on both: {before:?}");
    let twice = |id: &Digest| forks.active.find(id).is_some() || forks.tickets.find(id).is_some();
    assert!(!forks.blocks.keys().any(twice), "in the files or in memory");

    drop(forks);
    let mut forks = open(&dir);
    assert!(*forks.state() == ours.0 && of(&forks) == ours.1 && settled(&forks) == before);
    tickets(&mut forks, 1, last, at(time + 2));
    vote(&relay(forks.state(), at(time + 3), forks.ripest().unwrap()), &mut forks);
    assert_eq!(forks.ran(&ran[30], 5), forks.ran(&ran[25], 10)[5..]);

    // The mined chain's headers have to end where the snapshot's begin.
    forks.save().unwrap();
    let settled = forks.tickets.settled();
    drop(forks);
    let file = dir.join("headers/mined.ids");
    let mut ids = fs::read(&file).unwrap();
    assert_eq!(ids.len(), settled * 64);
    let mut records = fs::read(dir.join("headers/mined")).unwrap();
    ids.copy_within((settled - 2) * 64..(settled - 1) * 64, (settled - 1) * 64);
    records.copy_within((settled - 2) * RECORD..(settled - 1) * RECORD, (settled - 1) * RECORD);
    fs::write(&file, ids).unwrap();
    fs::write(dir.join("headers/mined"), records).unwrap();
    let refused = Forks::open(&dir, false, Machine::here().into(), |_| true).err().map(|e| e.kind());
    assert_eq!(refused, Some(ErrorKind::InvalidData));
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
fn the_last_final_block_s_step_is_known_however_long_mined_blocks_go_on_by_themselves() {
    let (dir, mut forks) = begun("back-long");
    let (anchor, late) = (forks.state().tip(), (money::HOLD + 9) * chain::TARGET);
    let last = vote(&relay(forks.state(), at(chain::TARGET), anchor), &mut forks);
    let quiet = forks.state().clone();
    for n in 0..2 {
        let b = back(&forks, forks.mined_tip().unwrap(), last, at(late + n * chain::TARGET), 0);
        assert_eq!(add(&mut forks, &b), Ok(true));
        assert_eq!((forks.state().tip(), forks.step(&last)), (b.header.id(), Some(RELAYS_FROM)));
    }
    // A relay's block on the last final one takes them off, and that one's step goes with it.
    let next = vote(&relay(&quiet, at(late), anchor), &mut forks);
    assert_eq!(forks.step(&next), Some(RELAYS_FROM + money::HOLD + 8));
    assert!(forks.step(&last).is_some_and(|step| step > RELAYS_FROM && step + money::HOLD < forks.state().height()));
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
fn no_block_of_a_later_step_than_the_release_s_runs_on_a_chain_without_that_one() {
    let (dir, mut forks) = begun("astray");
    let (anchor, start) = (forks.state().tip(), forks.state().clone());
    let (soon, late) = (chain::TARGET + 1, turns::MINED);
    let there = relay(&start, at(soon), anchor);
    let (id, step) = (there.header.id(), start.course().unwrap().step(at(soon)));
    forks.names(Some((step, id)));
    // Not a mined one, after an hour without a final block.
    let mined = back(&forks, anchor, anchor, at(late), 0);
    assert_eq!(add(&mut forks, &mined), Err(Refused::Astray));
    assert!(*forks.state() == start && forks.mined_tip() == Some(anchor));
    assert_eq!(forks.astray(), Some(mined.header.id()));
    // Once it is on the release's chain it goes on.
    assert_eq!((propose(&there, &mut forks), finish(&mut forks, &id)), (Ok(()), Ok(Finished::Final(true))));
    assert_eq!((forks.step(&id), forks.astray()), (Some(step), None));
    vote(&relay(forks.state(), at(late), anchor), &mut forks);
    fs::remove_dir_all(&dir).unwrap();

    // Nor a relay's, on another final block of that step.
    let (dir, mut forks) = begun("astray-beside");
    forks.names(Some((step, id)));
    let last = vote(&relay(&start, at(soon + 1), anchor), &mut forks);
    assert_eq!((forks.step(&last), forks.astray()), (Some(step), None), "it is of no later step");
    let next = relay(forks.state(), at(late), anchor);
    let past = next.header.id();
    assert_eq!(propose(&next, &mut forks), Err(Refused::Astray));
    assert_eq!(finish(&mut forks, &past), Err(Refused::Astray));
    assert!(!forks.good(&past), "no relay votes for it");
    assert_eq!((forks.state().tip(), forks.last().unwrap().at.1, forks.astray()), (last, last, Some(past)));

    // What ran before the release named its block stays, and nothing new runs on it.
    forks.names(None);
    assert_eq!((forks.astray(), finish(&mut forks, &past)), (None, Ok(Finished::Final(true))));
    forks.names(Some((step, id)));
    assert_eq!((forks.astray(), forks.state().tip()), (Some(past), past));
    assert_eq!(propose(&relay(forks.state(), at(late + 1), anchor), &mut forks), Err(Refused::Astray));
    assert_eq!(forks.state().tip(), past);
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn a_mined_block_whose_payments_break_a_rule_is_left_until_a_final_one_settles_that_they_never_run() {
    let (dir, mut forks) = begun("back-bad");
    let (anchor, quiet) = (forks.state().tip(), forks.state().clone());
    let mut bad = back(&forks, anchor, anchor, at(turns::MINED), 0);
    bad.header.state = [1; 64];
    assert_eq!(add(&mut forks, &bad), Err(Refused::Invalid(Reject::State)));
    assert_eq!((forks.state().tip(), forks.mined_tip()), (anchor, Some(anchor)));
    let more = ticket(&forks, bad.header.id(), anchor, at(turns::MINED + 1));
    let mut more = Block { header: Header { tree: [2; 64], ..more.header }, ..more };
    more.header.txs = more.txs_root();
    assert_eq!(add(&mut forks, &more), Ok(false), "nor one on it");
    let honest = back(&forks, anchor, anchor, at(turns::MINED), 1);
    assert_eq!(add(&mut forks, &honest), Ok(true));
    // A node that starts again finds that out again, and goes to the honest one though it has less work.
    drop(forks);
    let mut forks = open(&dir);
    assert_eq!((forks.state().tip(), forks.mined_tip()), (honest.header.id(), Some(honest.header.id())));
    let next = relay(&quiet, at(turns::MINED + 2), anchor);
    vote(&next, &mut forks);
    assert_eq!(forks.mined_tip(), Some(more.header.id()), "the most work, and its rewards are right");
    fs::remove_dir_all(&dir).unwrap();
}

/// Red if a mined block that breaks a rule with its payments keeps the one below it from being final here.
#[test]
fn a_mined_block_is_final_though_the_one_above_it_breaks_a_rule_with_its_payments() {
    let (dir, mut forks) = begun("above-bad");
    let anchor = forks.state().tip();
    let [ours, theirs] = [0, 1].map(|nonce| back(&forks, anchor, anchor, at(turns::MINED), nonce));
    assert_eq!((add(&mut forks, &ours), add(&mut forks, &theirs)), (Ok(true), Ok(false)));
    let more = back(&forks, ours.header.id(), anchor, at(turns::MINED + 1), 0);
    let mut bad = ticket(&forks, theirs.header.id(), anchor, at(turns::MINED + 1));
    bad.header.state = [1; 64];
    assert_eq!((add(&mut forks, &more), add(&mut forks, &bad)), (Ok(true), Ok(false)));
    let id = theirs.header.id();
    assert_eq!(finish(&mut forks, &id), Ok(Finished::Final(true)));
    assert_eq!((forks.state().tip(), forks.mined_tip()), (id, Some(id)));
    assert!(forks.judged(&bad.header.id()) && !forks.checked(&bad.header.id()));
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
fn a_final_block_that_none_names_for_long_keeps_its_roots_and_so_does_a_node_that_opens_again() {
    let (dir, mut forks) = begun("roots");
    let anchor = forks.state().tip();
    let mine = |forks: &mut Forks, last: Digest, steps: u64, txs: Vec<Tx>| {
        let (count, time) = (txs.len(), at(turns::MINED + steps * chain::TARGET));
        let mut b = ticket(forks, forks.mined_tip().unwrap(), last, time);
        b.txs = txs;
        forks.state().clone().completes(&mut b, &Machine::here()).unwrap();
        assert_eq!((add(forks, &b), b.txs.len()), (Ok(true), count));
        b.header.id()
    };
    let paid = spend(forks.state(), 1);
    let first = [spend(forks.state(), 2), spend(forks.state(), 3)];
    let middle = mine(&mut forks, anchor, 0, vec![paid]);
    let second = [spend(forks.state(), 4), spend(forks.state(), 5)];
    assert_ne!(first[0].anchor, second[0].anchor);
    // It is final, and those who mine have not heard of it.
    mine(&mut forks, anchor, 1, vec![]);
    assert_eq!(finish(&mut forks, &middle), Ok(Finished::Final(false)));
    forks.save().unwrap();
    let (ours, [one, two], [three, four]) = (forks.state().clone(), first, second);
    drop(forks);
    let mut forks = open(&dir);
    assert!(*forks.state() == ours);
    let late = state::ANCHORS as u64 + 4;
    mine(&mut forks, anchor, late, vec![one, three]);
    mine(&mut forks, middle, late + 1, vec![two, four]);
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

/// One that names no final block counts from no time at all: it carries payments within the hour too, for who knows a
/// final block as for who knows none. Once one has named a final block none after it may name none.
#[test]
fn a_mined_block_that_names_no_final_one_carries_payments_at_once_and_follows_none_that_names_one() {
    let ((dir, mut forks), away) = (begun("unnamed"), dir("unnamed-other"));
    let (mut other, _) = start(&away, usize::try_from(RELAYS_FROM).unwrap());
    let (anchor, none) = (forks.state().tip(), [0; 64]);
    assert!(other.state().tip() == anchor && other.last().is_none());
    let pays = |forks: &Forks, last: Digest, seconds: u64, n: u8| {
        let mut b = ticket(forks, forks.mined_tip().unwrap(), last, at(seconds));
        b.txs = vec![spend(forks.state(), n)];
        forks.state().clone().completes(&mut b, &Machine::here()).unwrap();
        assert_eq!(b.txs.len(), 1);
        b
    };
    let paid = pays(&forks, none, 1, 1);
    for node in [&mut forks, &mut other] {
        assert_eq!(add(node, &paid), Ok(true));
        assert_eq!(node.state().tip(), paid.header.id(), "it runs");
    }
    assert!(forks.state() == other.state());

    assert_eq!(takes(&pays(&forks, anchor, 2, 2), &mut forks), Err(Refused::Invalid(Reject::State)), "within the hour");
    let named = ticket(&forks, paid.header.id(), anchor, at(2));
    assert_eq!(add(&mut forks, &named), Ok(true));
    let hour = turns::MINED + 3;
    for seconds in [3, hour] {
        assert_eq!(
            takes(&pays(&forks, none, seconds, 2), &mut forks),
            Err(Refused::Header),
            "{seconds} seconds after it"
        );
    }
    assert_eq!(takes(&pays(&forks, anchor, hour, 2), &mut forks), Ok(true));
    drop((forks, other));
    fs::remove_dir_all(&dir).unwrap();
    fs::remove_dir_all(&away).unwrap();
}
