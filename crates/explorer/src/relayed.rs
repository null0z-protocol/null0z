//! The reader on a chain whose blocks relays make, over a link to a node in this process: with the feature
//! `relay-blocks` alone, since no network has a height from which they do.

use super::*;
use coinbase::Miner;
use coinbase::wrong::{Proof, Votes, Wrong, voted};
use forks::{Finished, Forks};
use money::RELAYS_FROM;
use peer::Final;
use rpc::Json;
use state::Machine;
use std::fs;
use std::net::{SocketAddr, TcpListener};
use std::sync::{Arc, Mutex};
use std::thread;
use tx::{Claim, Minted, TOutput};

const NOW: u64 = chain::GENESIS_TIME + 1_000_000;
/// The height of the block with the relays' bonds: the first whose words may carry their links.
const FUNDED: u64 = money::LINKS_FROM;

/// Seconds after the last block before the relays' own.
fn at(seconds: u64) -> u64 {
    chain::GENESIS_TIME + (RELAYS_FROM - 1) * chain::TARGET + seconds
}

/// The miner's address, of its notes and of its coins in the open.
fn miner() -> (keys::Address, keys::Spend) {
    (keys::address(&[9; 32], 0), keys::transparent(&[4; 32], 0))
}

/// A payment out of the pool of `state` into the open, told apart by `n`.
fn pays(state: &state::State, n: u8) -> Tx {
    let (shielded, open) = miner();
    let outputs = coinbase::pay(0, &[(shielded.clone(), 1), (shielded, 2)], [1; 32]).rewards;
    Tx {
        version: tx::VERSION,
        anchor: state.tree().root(),
        not_before: 0,
        reveal: [0; 32],
        pool: 0,
        moves: vec![],
        nullifiers: vec![[n; 64], [n + 100; 64]],
        outputs: outputs.into_iter().map(|reward| reward.output).collect(),
        t_inputs: vec![],
        t_outputs: vec![TOutput { value: money::COIN, t_addr: keys::t_address(&open) }],
        fee: tx::STEP,
        proof: vec![n],
        bond: None,
        carried: vec![],
        calls: vec![],
        full: None,
        seals: vec![],
    }
}

/// The relay whose bond the payment `n` posts.
fn relay(n: u8) -> keys::Identity {
    keys::Identity::new([20 + n; 32])
}

/// One that posts the bond of a relay of its own, by its `n`.
fn posts(state: &state::State, n: u8) -> Tx {
    let ((shielded, open), relay) = (miner(), relay(n));
    let mut tx = pays(state, n);
    let returns = [0, 1].map(|index| {
        let (value, rho) = (money::BOND, Bond::rho(&tx, index).unwrap());
        let note = note::Note { value, thing: note::Thing::NONE, rho, memo: [0; note::MEMO], lock: None };
        let (output, inner, inner2) = note::seal(&note, &shielded, [index; 32]);
        Minted { value, inner, inner2, output }
    });
    let until = chain::GENESIS_TIME + Claim::LASTS / 2;
    let end = *turns::link(&keys::node_name(relay.key()), &relay.links(until), 0);
    let claim = Claim::linked(&relay, &keys::t_address(&open), until, Some(end), [1; 32]);
    tx.bond = Some(Bond::post(claim, &open, returns));
    tx.fee = tx.fee.max(tx.floor());
    tx.own(&open, [2; 32]);
    tx
}

/// The link of the place that a relay's block of this `time` settles.
fn shows(state: &state::State, time: u64) -> Option<turns::Link> {
    let course = state.course()?;
    let (place, by) = course.open(time)?;
    let by = by?;
    let relay = [1, 7].map(relay).into_iter().find(|relay| keys::node_name(relay.key()) == by)?;
    Some(*turns::link(&by, &relay.links(course.until(&by, place)?), course.down(&by, place)?))
}

/// A relay's block of `time` on the last one that ran, which names the mined block `last` and shows this `link`.
fn relays(forks: &Forks, time: u64, last: Digest, txs: Vec<Tx>, link: Option<turns::Link>) -> Block {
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
    forks.state().clone().completes(&mut b, &Machine::here()).unwrap();
    b
}

/// The next mined block, of `time`, which names the final one `last`: with its reward alone, or if `runs` with `txs`
/// too, as those before the relays' own have it or those once none of them has been final for `turns::ALONE` seconds.
fn mines(forks: &mut Forks, (time, last): (u64, Digest), runs: bool, txs: Vec<Tx>, to: &Miner) -> Digest {
    let (prev, relayed) = (forks.mined_tip().unwrap(), forks.state().course().is_some());
    let end = forks.end(&prev).unwrap();
    // The fees are the relays' once they make the blocks.
    let fees: u64 = if relayed { 0 } else { txs.iter().map(|tx| tx.fee).sum() };
    let (tree, state) = (forks.state().tree_after(&txs).unwrap(), forks.state().root());
    let coinbase = coinbase::mined(end.height, to, money::reward(end.height) + fees, [1; 32]);
    let header = Header {
        version: state::VERSION,
        height: end.height,
        prev,
        time,
        difficulty: end.difficulty(time),
        tree: if runs { tree } else { [0; 64] },
        state: if runs { state } else { [0; 64] },
        last,
        txs: [0; 64],
        nonce: 0,
    };
    let mut b = Block {
        header,
        coinbase,
        reports: vec![],
        wrongs: vec![],
        txs,
        merge: vec![],
        results: vec![],
        link: None,
        round: 0,
    };
    b.header.txs = b.txs_root();
    if runs && relayed {
        forks.state().clone().completes(&mut b, &Machine::here()).unwrap();
    }
    assert_eq!(forks.add(&b, |_, _| [0; 32], NOW, |_| true), Ok(true));
    b.header.id()
}

/// Makes the block `id` final, by a proof that a reader of its own node does not check.
fn ends(forks: &mut Forks, id: Digest) -> Digest {
    let votes = vec![([1; 32], Box::new([0; peer::AM_SIGNATURE]))];
    let proof = Final { after: (0, [0; 64]), block: id, round: 0, votes }.encode();
    assert!(matches!(forks.finish(&id, &proof, 0, NOW, |_| true), Ok(Finished::Final(_))));
    id
}

/// Has the relay's block `b` proposed and made final.
fn made(forks: &mut Forks, b: &Block) -> Digest {
    assert_eq!(forks.proposed(b, NOW, |_| true, |_| {}), Ok(()));
    ends(forks, b.header.id())
}

/// Whose turn the `round` of the next block is, by whom the votes on it would be: the relay's name in hex.
fn turn(forks: &Forks, round: u32) -> String {
    let voters = forks.voters(&forks.state().tip(), 0).unwrap();
    hex(&voters[round as usize % voters.len()].0)
}

/// Answers whoever asks for the chain of `forks`, one after another. Returns where.
fn serves(forks: &Arc<Mutex<Forks>>) -> SocketAddr {
    let (listener, forks) = (TcpListener::bind("127.0.0.1:0").unwrap(), forks.clone());
    let place = listener.local_addr().unwrap();
    thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            let (mut seal, mut open) = link::accept(&mut stream, [5; 32]).unwrap();
            while let Ok(said) = open.receive(&mut stream) {
                let answer = peer::served(&Message::decode(&said).unwrap(), &forks.lock().unwrap()).unwrap();
                seal.send(&mut stream, &answer.encode()).unwrap();
            }
        }
    });
    place
}

/// Reads on into `to` from what lies there, as the program does when it starts again.
fn read(place: SocketAddr, to: &Path) -> Vec<End> {
    let mut known = kept(to);
    let mut link = Node::connect(TcpStream::connect(place).unwrap(), [7; 64]).unwrap();
    while reads(&mut link, to, &mut known).unwrap() {}
    assert!(kept(to) == known, "all that the next block needs is in the file");
    known
}

/// The files of the first blocks in `to`, up to one that is not there.
fn files(to: &Path) -> Vec<String> {
    (0..).map_while(|number: u64| fs::read_to_string(to.join(format!("{number}.json"))).ok()).collect()
}

/// A node whose chain ends in the last block before the relays' own, with the bonds of two of them.
fn begun(dir: &Path) -> Arc<Mutex<Forks>> {
    let mut forks = Forks::open(dir, true, Machine::here().into(), |_| true).unwrap();
    let to = Miner::Shielded(Box::new(miner().0));
    for height in 1..RELAYS_FROM {
        let txs = if height == FUNDED { vec![posts(forks.state(), 1), posts(forks.state(), 7)] } else { vec![] };
        mines(&mut forks, (chain::GENESIS_TIME + height * chain::TARGET, [0; 64]), true, txs, &to);
    }
    Arc::new(Mutex::new(forks))
}

/// The last block before the relays' own is final, and eight mined ones name it, the first paid in the open. Then a
/// relay's block brings two of them in, the next is of the same step and brings none, and the third comes after a step
/// without a block. Returns that one, and who made each: they are of a first, a second and a third round.
fn goes_on(forks: &mut Forks) -> (Digest, Vec<String>) {
    let ((shielded, open), anchor) = (miner(), forks.state().tip());
    let (shielded, open) = (Miner::Shielded(Box::new(shielded)), Miner::Public(keys::t_address(&open)));
    let to = |n| if n == 1 { &open } else { &shielded };
    ends(forks, anchor);
    let mined: Vec<Digest> = (1..=8).map(|n| mines(forks, (at(n), anchor), false, vec![], to(n))).collect();
    let mut by = vec![];
    let made = [(2, at(6), mined[1]), (3, at(8), mined[1]), (4, at(17), mined[3])].map(|(n, time, names)| {
        let mut b = relays(forks, time, names, vec![pays(forks.state(), n)], None);
        b.names(u32::from(n) - 2);
        by.push(turn(forks, b.round));
        made(forks, &b)
    });
    (made[2], by)
}

/// Two mined blocks with payments, `turns::ALONE` seconds after `last`, the final one. Returns the second, which is not
/// final yet.
fn goes_back(forks: &mut Forks, last: Digest) -> Digest {
    let (hour, to) = (17 + turns::ALONE, Miner::Shielded(Box::new(miner().0)));
    let mined = [(5, hour), (6, hour + 5)].map(|(n, time)| {
        let txs = vec![pays(forks.state(), n)];
        mines(forks, (at(time), last), true, txs, &to)
    });
    mined[1]
}

#[test]
fn each_block_is_written_by_its_number_with_the_mined_ones_whose_rewards_it_brings_in() {
    let dir = std::env::temp_dir().join(format!("coin-explorer-relayed-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let (whole, grown) = (dir.join("whole"), dir.join("grown"));
    fs::create_dir_all(&whole).unwrap();
    fs::create_dir_all(&grown).unwrap();
    let forks = begun(&dir.join("node"));
    let (place, node) = (serves(&forks), || forks.lock().unwrap());
    let last = |known: &[End]| known.last().map(|end| (end.number, end.id));

    let anchor = node().state().tip();
    assert_eq!(last(&read(place, &grown)), Some((RELAYS_FROM - 1, anchor)));
    let (third, mut by) = goes_on(&mut node());
    assert_eq!(last(&read(place, &grown)), Some((RELAYS_FROM + 2, third)));
    let second = goes_back(&mut node(), third);
    assert_eq!(last(&read(place, &grown)), Some((RELAYS_FROM + 2, third)), "none is shown before it is final");
    ends(&mut node(), second);
    let mut b = relays(&node(), at(30 + turns::ALONE), second, vec![], None);
    b.names(5);
    by.extend([String::new(), String::new(), turn(&node(), b.round)]);
    let newest = made(&mut node(), &b);

    // Read at once or as it grew it is the same, but for what was final as the mined ones before the relays' own were
    // read: the newest, and nothing yet. What the reader keeps is what the node has.
    let known = read(place, &whole);
    assert_eq!(known.last(), read(place, &grown).last());
    let (mut whole_files, now, unnamed) = (files(&whole), format!(r#""final":"{}""#, hex(&newest)), r#""final":"""#);
    for (file, number) in whole_files.iter_mut().zip(0..) {
        assert!(file.contains(if number < RELAYS_FROM { now.as_str() } else { unnamed }), "{number}");
        *file = file.replace(&now, unnamed);
    }
    assert_eq!(whole_files, files(&grown));
    let (node, end) = (node(), known.last().unwrap());
    let state = node.state();
    assert_eq!((end.number + 1, end.id), (state.blocks(), newest));
    assert!(end.registry.bonds == *state.bonds() && end.registry.pool == state.relay_pool());
    assert_eq!(state.bonds().registered().len(), 2);
    assert_eq!(end.ran.as_ref().map(|ran| &ran.course), state.course());
    says(&files(&whole), state);
    let told = files(&whole).into_iter().map(|file| rpc::parse(&file).unwrap().get("by").text().unwrap().to_owned());
    let told: Vec<String> = told.collect();
    let (before, since) = told.split_at(usize::try_from(RELAYS_FROM).unwrap());
    assert!(before.iter().all(String::is_empty) && since == by, "{since:?}");
    drop(node);
    fs::remove_dir_all(&dir).unwrap();
}

/// Each place shows its link but the one that the first step's chance waits for, so the next gives that of two steps.
#[test]
fn a_step_s_chance_is_in_the_file_of_the_block_that_gave_it_as_code_reads_it() {
    let dir = std::env::temp_dir().join(format!("coin-explorer-drawn-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let to = dir.join("read");
    fs::create_dir_all(&to).unwrap();
    let forks = begun(&dir.join("node"));
    let mut node = forks.lock().unwrap();
    let anchor = node.state().tip();
    let waits = node.state().course().unwrap().anchor().reads(RELAYS_FROM);
    for place in 0..waits + 3 {
        let time = at((place + 1) * turns::PLACE);
        let link = shows(node.state(), time).filter(|_| place != waits);
        assert_eq!(link.is_some(), place != waits, "place {place}");
        let b = relays(&node, time, anchor, vec![], link);
        made(&mut node, &b);
    }
    drop(node);
    read(serves(&forks), &to);

    let told = |file: &String| {
        let file = rpc::parse(file).unwrap();
        let Json::List(steps) = file.get("drawn") else { panic!("a list") };
        let step = |step: &Json| (step.get("step").number().unwrap(), step.get("value").text().unwrap().to_owned());
        steps.iter().map(step).collect::<Vec<_>>()
    };
    let drawn: Vec<Vec<(u64, String)>> = files(&to).iter().map(told).collect();
    let node = forks.lock().unwrap();
    let shown = |step| node.state().shown(step).map(|value| (step, hex(&value)));
    let steps: Vec<(u64, String)> = (RELAYS_FROM..).map_while(shown).collect();
    assert_eq!(drawn.len() as u64, node.state().blocks());
    assert_eq!(drawn.iter().map(Vec::len).filter(|steps| *steps > 0).collect::<Vec<_>>(), [2, 1]);
    assert!(drawn.concat() == steps && steps[0].1 == steps[1].1 && steps[1].1 != steps[2].1, "{drawn:?}");
    drop(node);
    fs::remove_dir_all(&dir).unwrap();
}

/// The reader has let go of the steps before that one, as the node has.
#[test]
fn a_block_that_proves_a_wrong_vote_in_the_last_step_it_is_punished_in_is_read() {
    let dir = std::env::temp_dir().join(format!("coin-explorer-punished-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let to = dir.join("read");
    fs::create_dir_all(&to).unwrap();
    let forks = begun(&dir.join("node"));
    let mut node = forks.lock().unwrap();
    let (anchor, hold) = (node.state().tip(), coinbase::bonds::hold(RELAYS_FROM));
    let twice = |n: u8, after: (u64, Digest)| {
        let relay = relay(n);
        let said = [1, 2].map(|block| {
            let message = finality::Message { round: 0, said: finality::Said::First(Some([block; 64]), None) };
            (message, Box::new(relay.vote(&voted(&after, message), [5; 32])))
        });
        Wrong { key: Box::new(*relay.key()), proof: Proof::Votes(Votes { after, said }) }
    };
    // The next final block, some seconds into a step after the anchor's: its number and ID, and how many it proves.
    let mut grows = |step: u64, since: u64, wrongs: Vec<Wrong>| {
        let mut b = relays(&node, at(step * chain::TARGET + since), anchor, vec![], None);
        b.wrongs = wrongs;
        node.state().clone().completes(&mut b, &Machine::here()).unwrap();
        let (count, id) = (b.wrongs.len(), made(&mut node, &b));
        ((node.state().blocks() - 1, id), count)
    };
    let [(first, _), (second, _)] = [1, 2].map(|step| grows(step, 0, vec![]));
    assert_eq!(grows(1 + hold, 0, vec![twice(1, first)]).1, 1);
    assert_eq!(grows(2 + hold, 0, vec![twice(7, first)]).1, 0);
    let (newest, count) = grows(2 + hold, turns::TURN, vec![twice(7, second)]);
    assert_eq!(count, 1);
    drop(node);

    let known = read(serves(&forks), &to);
    let (end, node) = (known.last().unwrap(), forks.lock().unwrap());
    assert_eq!((end.number, end.id), newest);
    assert_eq!(end.registry.bonds, *node.state().bonds());
    assert_eq!(end.ran.as_ref().map(|ran| &ran.course), node.state().course());
    drop(node);
    fs::remove_dir_all(&dir).unwrap();
}

/// What the files of [`goes_on`], [`goes_back`] and one relay's block more have to say, `state` being the node's.
fn says(files: &[String], state: &state::State) {
    let files: Vec<Json> = files.iter().map(|text| rpc::parse(text).unwrap()).collect();
    let number = |file: &Json, field: &str| file.get(field).number().unwrap();
    assert_eq!(files.len() as u64, state.blocks());
    assert!(files.iter().zip(0..).all(|(file, at)| number(file, "height") == at));
    assert!(files.windows(2).all(|two| two[1].get("prev").text() == two[0].get("id").text()));

    // Of each block its step, whether a relay made it, and the heights of the mined ones it brings in.
    let told = |file: &Json| {
        let Json::List(mined) = file.get("brought") else { panic!("a list") };
        let mined: Vec<u64> = mined.iter().map(|mined| number(mined, "height") - RELAYS_FROM).collect();
        (number(file, "step"), *file.get("relayed") == Json::Bool(true), mined)
    };
    let (before, since) = files.split_at(usize::try_from(RELAYS_FROM).unwrap());
    assert!(before.iter().zip(0..).all(|(file, at)| told(file) == (at, false, vec![])));
    let expected = [
        (0, true, vec![0, 1]),
        (0, true, vec![]),
        (2, true, vec![2, 3]),
        (14, false, vec![4, 5, 6, 7, 8]),
        (15, false, vec![9]),
        (17, true, vec![]),
    ];
    let expected = expected.map(|(step, relayed, mined)| (RELAYS_FROM + step, relayed, mined));
    assert_eq!(since.iter().map(told).collect::<Vec<_>>(), expected);
    assert_eq!(since[0].get("mined").param(0).get("value").number(), Some(money::reward(RELAYS_FROM)));

    // Fees are in the reward of a mined block before the relays' own alone. One since brings in itself or others.
    assert!(
        before.iter().zip(0..).all(|(file, at)| number(file, "reward") == money::reward(at) + number(file, "fees"))
    );
    for file in since {
        let Json::List(mined) = file.get("brought") else { panic!("a list") };
        assert_eq!(number(file, "reward"), mined.iter().map(|mined| number(mined, "reward")).sum::<u64>());
        assert!(*file.get("relayed") == Json::Bool(true) || !mined.is_empty());
    }
    assert!([before, since].iter().all(|files| {
        let paid = |file: &&Json| *file.get("relayed") == Json::Bool(false) && number(file, "fees") > 0;
        files.iter().any(|file| paid(&file))
    }));

    // The coins that are new are those of every step that passed and of every mined block that came in, once each.
    let sum = |field| files.iter().map(|file| number(file, field)).sum::<u64>();
    let steps: u64 = (0..=state.height()).map(|step| money::treasury(step) + money::relay_share(step)).sum();
    let mined: u64 = (0..=state.course().unwrap().mined().0).map(money::reward).sum();
    assert_eq!(sum("reward") + sum("treasury") + sum("relay_share") - sum("fees"), steps + mined);
}
