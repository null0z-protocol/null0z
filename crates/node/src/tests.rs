//! The node's tests: nodes on this machine talking over real links, on test chains.

use super::*;
use crate::line::Line;
use crate::locks::{Coin, Payment};
use crate::peers::{kept, pick, room, say, shown};
use crate::relays::{Guard, claimed, guarded, guards};
use chain::Header;
use mempool::Refused::{Clash, Invalid, Stamp};
use peer::{Lock, Peer};
use state::{Reject, State};
use std::sync::{Arc, LazyLock};
use std::time::Instant;
use tx::Paid;

type Work = fn(&[u8; 32], &[u8]) -> [u8; 32];
type ProofOk = fn(Proved<'_>) -> bool;
type Test = Node<Work, ProofOk>;

static MINER: LazyLock<keys::Address> = LazyLock::new(|| keys::address(&[9; 32], 0));

/// A listening node that holds `blocks`, and where it listens.
fn node(name: &str, blocks: &[Block]) -> (Arc<Test>, SocketAddr) {
    checking(name, blocks, |_| true)
}

/// The same, checking the proofs of the transactions it is sent with `proof_ok`.
fn checking(name: &str, blocks: &[Block], proof_ok: ProofOk) -> (Arc<Test>, SocketAddr) {
    made(name, blocks, proof_ok, |node| node)
}

/// The same, as `make` makes it from the node opened.
fn made(name: &str, blocks: &[Block], proof_ok: ProofOk, make: impl FnOnce(Test) -> Test) -> (Arc<Test>, SocketAddr) {
    made_on(TcpListener::bind("127.0.0.1:0").unwrap(), name, blocks, proof_ok, make)
}

/// The same, listening on `listener`.
fn made_on(
    listener: TcpListener,
    name: &str,
    blocks: &[Block],
    proof_ok: ProofOk,
    make: impl FnOnce(Test) -> Test,
) -> (Arc<Test>, SocketAddr) {
    let dir = std::env::temp_dir().join(format!("coin-node-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let work: Work = |_, _| [0; 32];
    let node = Arc::new(make(Node::open(&dir, false, work, proof_ok).unwrap()));
    for b in blocks {
        lock(&node.forks).add(b, |_, _| [0; 32], now(), |_| true).unwrap();
    }
    let (at, listening) = (listener.local_addr().unwrap(), node.clone());
    thread::spawn(move || listening.listen(&listener));
    (node, at)
}

#[test]
fn a_wrong_of_a_relay_with_no_pay_held_stops_no_miner() {
    use coinbase::wrong::{PLACE, ROUTE, Said};
    let (a, _) = node("wrong-nothing", &mine(2));
    let said = |place: u8| Said {
        bond: [1; 64],
        place: [place; PLACE],
        route: Box::new([4; ROUTE]),
        time: now(),
        signature: Box::new([0; peer::AM_SIGNATURE]),
    };
    lock(&a.wrongs).push(Wrong { key: Box::new([7; peer::AM_KEY]), said: [said(1), said(2)], taken: 0 });
    assert!(a.mine(&Miner::Shielded(Box::new(MINER.clone())), 1, &a.work).unwrap(), "its block is taken");
    assert_eq!(lock(&a.wrongs).len(), 1, "it waits for pay to take");
}

#[test]
fn headers_hashed_beforehand_go_a_key_at_a_time_and_end_at_the_first_without_work() {
    static ASKED: Mutex<Vec<(u8, u8)>> = Mutex::new(vec![]);
    let dir = std::env::temp_dir().join(format!("coin-node-{}-beforehand", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let work: Work = |key, bytes| {
        lock(&ASKED).push((key[0], bytes[0]));
        std::thread::sleep(Duration::from_millis(5));
        [if bytes[0] == 9 { 0xff } else { 0 }; 32]
    };
    let proof_ok: ProofOk = |_| true;
    let node: Test = Node::open(&dir, false, work, proof_ok).unwrap();
    let before = |asked: &[(u8, u8)]| {
        lock(&ASKED).clear();
        let asked = asked.iter().map(|&(key, byte)| peer::Asked { key: [key; 32], bytes: vec![byte], difficulty: 2 });
        (node.hashed_before(asked.collect()), lock(&ASKED).clone())
    };
    assert_eq!(before(&[(2, 1), (1, 2), (2, 3), (1, 4)]), (true, vec![(1, 2), (1, 4), (2, 1), (2, 3)]));
    assert_eq!(before(&[(1, 5), (1, 9), (1, 6), (2, 7)]), (false, vec![(1, 5), (1, 9)]));
    // Two peers' at once: one's after the other's.
    lock(&ASKED).clear();
    std::thread::scope(|scope| {
        for key in [3, 4] {
            let asked = (10..18).map(|byte| peer::Asked { key: [key; 32], bytes: vec![byte], difficulty: 2 }).collect();
            scope.spawn(|| node.hashed_before(asked));
        }
    });
    assert_eq!(lock(&ASKED).chunk_by(|one, next| one.0 == next.0).count(), 2);
    drop(node);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Of a peer's two headers the second lacks its work, and its key comes first: the peer is refused for it, and the
/// first is not hashed under the chain's lock.
#[test]
fn headers_without_their_work_are_refused_before_they_are_measured() {
    static HASHED: AtomicUsize = AtomicUsize::new(0);
    let dir = std::env::temp_dir().join(format!("coin-node-{}-refused-early", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    // Only a Monero block's key gives a hash that is work, and the hashes under it are counted.
    let work: Work = |key, _| {
        let merged = *key == [0xff; 32];
        HASHED.fetch_add(usize::from(merged), Relaxed);
        [if merged { 0 } else { 0xff }; 32]
    };
    let proof_ok: ProofOk = |_| true;
    let node: Test = Node::open(&dir, false, work, proof_ok).unwrap();
    lock(&node.forks).add(&state::genesis(), |_, _| [0; 32], now(), |_| true).unwrap();
    // A second apart, until one is harder than the first: any hash is work at `chain::START`.
    let (mut headers, mut times) = (Vec::<Header>::new(), vec![chain::GENESIS_TIME]);
    while headers.last().is_none_or(|last| last.difficulty == chain::START) {
        let (height, time) = (times.len() as u64, times[times.len() - 1] + 1);
        headers.push(Header {
            aux: vec![],
            version: state::VERSION,
            height,
            prev: headers.last().map_or(chain::GENESIS_ID, Header::id),
            time,
            difficulty: chain::difficulty(chain::GENESIS_TIME, (0, 0), height, &times, time),
            tree: [0; 64],
            txs: [0; 64],
            nonce: 0,
        });
        times.push(time);
    }
    // The smallest Monero block whose coinbase commits to the first.
    let mut blob = [&[16, 0, 1][..], &[8; 32], &[0; 4], &[2, 60, 1, 0xff, 5, 1, 1, 2]].concat();
    blob.extend([&[7; 32][..], &[35, 3, 33, 0], &chain::monero::commitment(&headers[0]), &[0, 0]].concat());
    headers[0].aux = chain::monero::Block::from_blob(&blob, [0xff; 32], vec![]).unwrap().encode();
    let mut peer = Peer::new(&lock(&node.forks)).0;
    let at = SocketAddr::from(([192, 0, 2, 1], 1));
    assert!(node.heard(at, &mut peer, &Message::Headers(headers).encode()).is_err());
    assert_eq!(HASHED.load(Relaxed), 0, "the first header's, whose work is good, was measured with the rest");
    drop(node);
    let _ = std::fs::remove_dir_all(&dir);
}

/// A new last block's work is hashed with the chain let go, so nobody waits for the chain meanwhile; one without its
/// work ends its sender's link there.
#[test]
fn a_new_last_block_is_hashed_with_the_chain_let_go() {
    static ASKED: AtomicUsize = AtomicUsize::new(0);
    static GO: AtomicBool = AtomicBool::new(false);
    static LACKING: Mutex<Vec<u8>> = Mutex::new(vec![]);
    // Each hash waits until the test has looked at the chain.
    let work: Work = |_, bytes| {
        ASKED.fetch_add(1, Relaxed);
        let began = Instant::now();
        while !GO.load(Relaxed) && began.elapsed() < Duration::from_secs(10) {
            thread::sleep(Duration::from_millis(1));
        }
        [if *lock(&LACKING) == bytes { 0xff } else { 0 }; 32]
    };
    let dir = std::env::temp_dir().join(format!("coin-node-{}-let-go", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let proof_ok: ProofOk = |_| true;
    let node: Test = Node::open(&dir, false, work, proof_ok).unwrap();
    // A second apart, so the last is harder than the first: any hash is work at `chain::START`.
    let mut blocks = timed(9, |height| chain::GENESIS_TIME + height);
    let good = blocks.pop().unwrap().header;
    assert!(good.difficulty > chain::START);
    for b in &blocks {
        lock(&node.forks).add(b, |_, _| [0; 32], now(), |_| true).unwrap();
    }
    let bad = Header { nonce: 1, ..good.clone() };
    *lock(&LACKING) = chain::blob(&bad).to_vec();
    for (tip, stays) in [(good, true), (bad, false)] {
        ASKED.store(0, Relaxed);
        GO.store(false, Relaxed);
        let (at, mut peer) = (SocketAddr::from(([192, 0, 2, 1], 1)), Peer::new(&lock(&node.forks)).0);
        node.heard(at, &mut peer, &Message::Headers(vec![]).encode()).unwrap(); // it has nothing this node lacks
        let (free, heard) = thread::scope(|scope| {
            let hearing = scope.spawn(|| node.heard(at, &mut peer, &Message::Tip(tip).encode()));
            until(|| ASKED.load(Relaxed) > 0);
            let free = node.forks.try_lock().is_ok();
            GO.store(true, Relaxed);
            (free, hearing.join().unwrap())
        });
        assert!(free, "the chain is free while the block is hashed");
        assert_eq!((heard.is_ok(), ASKED.load(Relaxed)), (stays, 1), "and it is hashed once");
    }
    drop(node);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Blocks after which a test chain's first rewards have matured into the pool, so payments can come out of it.
const FUNDED: u64 = money::MATURITY + 3;

/// The time of a test chain's block at `height`: a target after the one before once block 0 is old enough, closer
/// together while the chain is young, so that the longest test chain, `peer::BATCH` and a few, ends before now.
fn dated(height: u64) -> u64 {
    let step = now().saturating_sub(chain::GENESIS_TIME) / (peer::BATCH as u64 + 100);
    chain::GENESIS_TIME + height * step.clamp(1, chain::TARGET)
}

fn mine(blocks: u64) -> Vec<Block> {
    timed(blocks, dated)
}

/// The same, each block but the first at the time `dated` gives for its height.
fn timed(blocks: u64, dated: impl Fn(u64) -> u64) -> Vec<Block> {
    let mut state = State::default();
    let mined = (0..blocks).map(|_| {
        let height = state.height();
        if height == 0 {
            let b = state::genesis(); // every chain's first
            state.apply(&b, &[0; 32], now(), |_| true).unwrap();
            return b;
        }
        let header = Header {
            aux: vec![],
            version: state::VERSION,
            height,
            prev: state.tip(),
            time: dated(height),
            difficulty: state.difficulty(dated(height)),
            tree: state.tree_after(&[]).unwrap(),
            txs: [0; 64],
            nonce: 0,
        };
        let coinbase = coinbase::pay(height, &[(MINER.clone(), money::reward(height))], [1; 32]);
        let mut b = Block { header, coinbase, reports: vec![], wrongs: vec![], txs: vec![], merge: vec![] };
        b.header.txs = b.txs_root();
        state.apply(&b, &[0; 32], now(), |_| true).unwrap();
        b
    });
    mined.collect()
}

/// `blocks`, each but the first with the work of a Monero block whose coinbase makes `outputs`, as `P2Pool`'s pays
/// every miner of its window: an output is 34 bytes.
fn merged(mut blocks: Vec<Block>, outputs: usize) -> Vec<Block> {
    for block in &mut blocks[1..] {
        let mut blob = [&[16, 0, 1][..], &[8; 32], &[0; 4], &[2, 60, 1, 0xff, 5]].concat();
        chain::monero::put(&mut blob, outputs as u64);
        blob.extend([&[1, 2][..], &[7; 32]].concat().repeat(outputs));
        blob.extend([&[35, 3, 33, 0][..], &chain::monero::commitment(&block.header), &[0, 0]].concat());
        block.header.aux = chain::monero::Block::from_blob(&blob, [0xff; 32], vec![]).unwrap().encode();
    }
    blocks
}

/// Has `from` connect to the node at `to`, and waits until `node` holds `height` blocks.
fn joined(from: &Arc<Test>, to: SocketAddr, node: &Test, height: u64) {
    let from = from.clone();
    thread::spawn(move || from.connect(&to.to_string()));
    until(|| node.height() == height);
}

/// A SOCKS5 proxy as Tor's is, for links to this machine: where it listens, and the names it was asked for.
fn proxy() -> (SocketAddr, Arc<Mutex<Vec<String>>>) {
    use std::io::{Read, Write};
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let (at, asked) = (listener.local_addr().unwrap(), Arc::new(Mutex::new(vec![])));
    let names = asked.clone();
    thread::spawn(move || {
        for mut near in listener.incoming().flatten() {
            let (mut hello, mut ask) = ([0; 3], [0; 5]);
            near.read_exact(&mut hello).unwrap();
            near.write_all(&[5, 0]).unwrap();
            near.read_exact(&mut ask).unwrap();
            let mut name = vec![0; usize::from(ask[4]) + 2];
            near.read_exact(&mut name).unwrap();
            let port = u16::from_le_bytes([name.pop().unwrap(), name.pop().unwrap()]);
            let name = String::from_utf8(name).unwrap();
            lock(&names).push(name.clone());
            let far = TcpStream::connect((name.as_str(), port)).unwrap();
            near.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).unwrap();
            let (mut back, mut forth) = (far.try_clone().unwrap(), near.try_clone().unwrap());
            thread::spawn(move || std::io::copy(&mut back, &mut near));
            thread::spawn(move || std::io::copy(&mut forth, &mut { far }));
        }
    });
    (at, asked)
}

#[test]
fn a_node_behind_tor_links_by_the_proxy_and_names_no_place() {
    let (blocks, (proxy, asked)) = (mine(3), proxy());
    let (a, a_at) = node("tor-a", &blocks);
    let dir = std::env::temp_dir().join(format!("coin-node-{}-tor-b", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let (work, ok): (Work, ProofOk) = (|_, _| [0; 32], |_| true);
    let b: Arc<Test> = Arc::new(Node::open(&dir, false, work, ok).unwrap().through(Some(proxy.to_string())));
    let (listener, listening) = (TcpListener::bind("127.0.0.1:0").unwrap(), b.clone());
    thread::spawn(move || listening.listen(&listener));
    // The peer is named, not numbered: the proxy looks the name up, as Tor does an onion address.
    let (joining, to) = (b.clone(), format!("localhost:{}", a_at.port()));
    thread::spawn(move || joining.connect(&to));
    until(|| b.height() == 3);
    assert_eq!(*lock(&asked), ["localhost"], "the link went by the proxy");
    // It takes connections, but tells the peer no place, and remembers none for the peer.
    thread::sleep(Duration::from_millis(300));
    assert!(lock(&a.book).known.is_empty() && lock(&b.book).known.is_empty());
    // A proxy that is not there is an error, not a link made without it.
    let alone = Node::open(&dir.with_extension("alone"), false, work, ok).unwrap();
    let alone: Test = alone.through(Some("127.0.0.1:1".into()));
    assert_eq!(lock(&alone.peers).len(), 0);
    let _ = alone.connect(&a_at.to_string());
    assert_eq!(lock(&alone.peers).len(), 0);
}

#[track_caller]
fn until(done: impl Fn() -> bool) {
    let start = Instant::now();
    while !done() {
        assert!(start.elapsed() < Duration::from_secs(30));
        thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn a_peer_that_joined_is_told_of_by_name_and_cannot_say_the_node_is_out_of_date() {
    let (a, at) = node("named", &mine(1));
    let mut stream = TcpStream::connect(at).unwrap();
    let (mut seal, _open) = link::connect(&mut stream, [7; 64]).unwrap();
    let me = keys::Identity::new([5; 32]);
    let signature = me.sign(seal.name(), [1; 32]);
    let am = |signature| Message::Am(Box::new(*me.key()), Box::new(signature), u32::MAX).encode();
    // A false signature is not believed.
    seal.send(&mut stream, &am([0; keys::T_SIGNATURE])).unwrap();
    thread::sleep(Duration::from_millis(300));
    assert_eq!(lock(&a.odd).1, []);
    seal.send(&mut stream, &am(signature)).unwrap();
    until(|| !lock(&a.odd).1.is_empty());
    let told = a.other_protocols();
    assert_eq!(told, [(format!("named {}", hex(&keys::node_name(me.key())[..4])), u32::MAX)], "not its place");
    assert!(!a.outdated(), "only a pinned peer says the node is out of date");
}

#[test]
fn a_peer_on_the_internet_cannot_send_a_node_knocking_inside_private_networks() {
    let place = |text: &str| text.parse::<SocketAddr>().unwrap();
    let (outside, inside) = (place("5.180.151.214:18445"), place("192.168.1.20:18445"));
    assert!(kept(place("203.0.114.9:18445"), outside), "a place on the internet");
    for private in ["10.0.0.5:18445", "192.168.1.9:1", "172.16.4.4:18445", "100.64.0.1:18445", "169.254.1.1:9"] {
        assert!(!kept(place(private), outside), "{private} from a peer on the internet");
        assert!(kept(place(private), inside), "{private} from a peer on the same kind of network");
    }
    for odd in ["[fd00::1]:18445", "[fe80::1]:18445", "0.0.0.0:18445", "224.0.0.1:18445", "127.0.0.1:18445"] {
        assert!(!kept(place(odd), outside), "{odd} from a peer on the internet");
    }
    assert!(kept(place("127.0.0.1:18551"), place("127.0.0.1:18552")), "nodes on one machine, as in tests");
    assert!(!kept(place("203.0.114.9:0"), outside), "no port");
}

#[test]
fn a_chain_and_then_a_new_block_reach_every_node() {
    let blocks = mine(6);
    let ((a, a_at), (b, b_at), (c, _), (d, _)) =
        (node("a", &blocks[..5]), node("b", &[]), node("c", &[]), node("d", &blocks));
    joined(&b, a_at, &b, 5);
    joined(&c, b_at, &c, 5);
    // The node with one block more connects to the first, which tells the second, which tells the third. The
    // third may hear it first from the fourth, whose place it learns, so each is waited for.
    joined(&d, a_at, &c, 6);
    until(|| a.height() == 6 && b.height() == 6);
    // Each has heard a last block and none is ahead of it: caught up, so a miner among them mines.
    until(|| [&a, &b, &c, &d].iter().all(|node| node.synced()));
}

#[test]
fn a_node_whose_last_block_is_old_does_not_mine_below_a_peer_s() {
    // Part of the chain taken, the rest not yet: a peer that is not pinned has said a higher last block. The
    // node's last block is long past, so its next would come at the least difficulty and be thrown away.
    let (behind, _) = node("behind", &mine(6)[..3]);
    behind.heard.store(true, Relaxed);
    behind.claimed.store(5, Relaxed);
    assert!(!behind.synced(), "a peer is ahead and the last block is old");
    // Once it has what the peer said, or when no peer says more, it is caught up and mines.
    behind.claimed.store(2, Relaxed);
    assert!(behind.synced());
}

#[test]
fn a_mined_block_reaches_a_peer() {
    let ((a, a_at), (b, _)) = (node("miner", &[]), node("hears", &[]));
    assert!(!a.synced(), "no peer yet");
    joined(&b, a_at, &b, 1);
    until(|| !lock(&a.peers).is_empty());
    // A chain started again: no node has a block to tell of, so with a peer and nothing said it is caught up.
    until(|| a.synced() && b.synced());
    assert!(a.mine(&Miner::Shielded(Box::new(MINER.clone())), 1, &a.work).unwrap());
    until(|| b.height() == 2);
}

#[test]
fn a_miner_may_take_its_reward_in_the_open() {
    let (a, _) = node("open", &[]);
    let t_addr = keys::t_address(&keys::transparent(&[4; 32], 0));
    let miner = super::miner(&wallet::t_text(&t_addr)).unwrap();
    assert!(matches!(super::miner(&wallet::text(&MINER)), Some(Miner::Shielded(_))), "private by default");
    // Block 0 is the one in the code; each mined after it pays the reward in the open.
    for height in 1..3 {
        assert!(a.mine(&miner, 1, &a.work).unwrap());
        let tip = lock(&a.forks).state().tip();
        let block = lock(&a.forks).light(&tip).unwrap();
        assert!(block.coinbase.rewards.is_empty());
        let public: Vec<_> = block.coinbase.public.iter().map(|out| (out.value, out.t_addr)).collect();
        let paid = Some((money::reward(height), t_addr)).filter(|(value, _)| *value > 0);
        assert_eq!(public, paid.into_iter().collect::<Vec<_>>(), "block {height}");
    }
}

/// A payment that fits `node`'s chain, its proof a byte: the tests' nodes check none.
fn payment(node: &Test) -> Tx {
    let outputs = coinbase::pay(0, &[(MINER.clone(), 1), (MINER.clone(), 2)], [1; 32]).rewards;
    Tx {
        version: tx::VERSION,
        anchor: lock(&node.forks).state().tree().root(),
        not_before: 0,
        reveal: [0; 32],
        pool: 0,
        moves: vec![],
        nullifiers: vec![[1; 64], [2; 64]],
        outputs: outputs.into_iter().map(|reward| reward.output).collect(),
        t_inputs: vec![],
        t_outputs: vec![],
        fee: tx::STEP,
        proof: vec![1],
        bond: None,
        carried: vec![],
        calls: vec![],
    }
}

#[test]
fn a_payment_early_at_one_tip_is_taken_at_the_next_and_one_with_a_false_proof_stays_refused() {
    let (a, _) = checking("early", &mine(2), |asked| !matches!(asked, Proved::Tx(tx, _) if tx.proof == [9]));
    let peer: SocketAddr = "127.0.0.1:9".parse().unwrap();
    let sent = |tx: &Tx| a.told_all(Tx::decode(&tx.encode()).unwrap(), mempool::stamp(tx), peer);
    let waits = |tx: &Tx| lock(&a.pool).held(&tx.id()).is_some();
    // Its maker's chain is a block ahead of this node's.
    let early = Tx { not_before: a.height() + 1, ..payment(&a) };
    let forged = Tx { nullifiers: vec![[3; 64], [4; 64]], proof: vec![9], ..payment(&a) };
    assert_eq!(sent(&early), Err(Invalid(Reject::Early)));
    assert_eq!(sent(&forged), Err(Invalid(Reject::Proof)));
    assert!(sent(&early).is_ok() && !waits(&early), "sent again at one tip it is not looked at");
    assert!(a.mine(&Miner::Shielded(Box::new(MINER.clone())), 1, &a.work).unwrap());
    assert!(sent(&early).is_ok() && waits(&early), "the block it waited for is there");
    assert!(a.refuses(&[crate::transactions::whole(&forged)]), "no block makes a false proof hold");
}

/// `tx` posting the bond of `relay`, which `owner` is to own and signs.
fn posting(mut tx: Tx, relay: &keys::Identity, owner: &keys::Spend) -> Tx {
    let returns = [0, 1].map(|index| {
        let (value, rho) = (money::BOND, tx::Bond::rho(&tx, index).unwrap());
        let note = note::Note { value, rho, memo: [0; note::MEMO], lock: None };
        let (output, inner, inner2) = note::seal(&note, &MINER, [index; 32]);
        tx::Minted { value, inner, inner2, output }
    });
    let claim = tx::Claim::new(relay, &keys::t_address(owner), chain::GENESIS_TIME + tx::Claim::LASTS / 2, [1; 32]);
    tx.bond = Some(tx::Bond::post(claim, owner, returns));
    // A posting's public bytes are paid for by the step.
    tx.fee = tx.fee.max(tx.floor());
    tx.own(owner, [2; 32]);
    tx
}

/// A relay whose chain registers it and three more by equal bonds, those three's identities, and two payments
/// of one public coin, the only one there is.
fn locking(name: &str) -> (Arc<Test>, SocketAddr, [keys::Identity; 3], [Tx; 2]) {
    let (a, at) = made(name, &[], |_| true, |node| node.relaying(Some("127.0.0.1:1".parse().unwrap())));
    let others = [11, 12, 13].map(|seed| keys::Identity::new([seed; 32]));
    let payer = keys::transparent(&[4; 32], 0);
    let owner = keys::t_address(&payer);
    let mut state = State::default();
    let mut add = |txs: Vec<Tx>| {
        let height = state.height();
        let b = if height == 0 {
            state::genesis()
        } else {
            let time = dated(height);
            let fees: u64 = txs.iter().map(|tx| tx.fee).sum();
            let header = Header {
                aux: vec![],
                version: state::VERSION,
                height,
                prev: state.tip(),
                time,
                difficulty: state.difficulty(time),
                tree: state.tree_after(&txs).unwrap(),
                txs: [0; 64],
                nonce: 0,
            };
            let coinbase = coinbase::pay(height, &[(MINER.clone(), money::reward(height) + fees)], [1; 32]);
            let mut b = Block { header, coinbase, reports: vec![], wrongs: vec![], txs, merge: vec![] };
            b.header.txs = b.txs_root();
            b
        };
        state.apply(&b, &[0; 32], now(), |_| true).unwrap();
        lock(&a.forks).add(&b, |_, _| [0; 32], now(), |_| true).unwrap();
        (state.height(), state.tree().root())
    };
    let mut tip = (0, [0; 64]);
    for _ in 0..FUNDED {
        tip = add(vec![]);
    }
    let mut posts: Vec<Tx> = (10_u8..)
        .step_by(2)
        .zip(others.iter().chain([&a.identity]))
        .map(|(n, relay)| {
            let nullifiers = vec![[n; 64], [n + 1; 64]];
            posting(Tx { anchor: tip.1, nullifiers, ..payment(&a) }, relay, &payer)
        })
        .collect();
    // A second coin at the payer's address, which neither payment spends.
    let t_outputs =
        vec![tx::TOutput { value: money::COIN, t_addr: owner }, tx::TOutput { value: money::COIN, t_addr: owner }];
    posts.push(Tx { anchor: tip.1, nullifiers: vec![[90; 64], [91; 64]], t_outputs, ..payment(&a) });
    let coin = posts[4].id();
    add(posts);
    for _ in 0..locks::DEEP {
        add(vec![]);
    }
    assert_eq!(lock(&a.forks).state().bonded().len(), 4);
    for other in &others {
        lock(&a.known).push((keys::node_name(other.key()), Box::new(*other.key())));
    }
    let pays = |to: u8| {
        let input = tx::TInput {
            tx: coin,
            index: 0,
            key: *payer.ml_dsa.verification_key.as_ref(),
            other: keys::t_other(&payer),
            signature: [0; keys::T_SIGNATURE],
            locked: None,
            fallback: None,
            multi: None,
        };
        let to = keys::t_address(&keys::transparent(&[to; 32], 0));
        let t_outputs = vec![tx::TOutput { value: money::COIN - tx::STEP, t_addr: to }];
        let (nullifiers, outputs, proof) = (vec![], vec![], vec![]);
        let mut tx = Tx { nullifiers, outputs, proof, t_inputs: vec![input], t_outputs, ..payment(&a) };
        let id = tx.id();
        tx.t_inputs[0].signature = keys::t_sign(&payer, &id, [4; 32]);
        tx
    };
    let both = [pays(5), pays(6)];
    (a, at, others, both)
}

/// The word of the relay `by` at `height` on the payment `id` of `coins`.
fn word(by: &keys::Identity, height: u64, id: [u8; 64], coins: Vec<Coin>) -> Lock {
    let signature = Box::new([0; keys::T_SIGNATURE]);
    let mut word = Lock { relay: keys::node_name(by.key()), height, payments: vec![(id, coins)], signature };
    word.signature = Box::new(by.lock(&word.signed(), [1; 32]));
    word
}

fn named(tx: &Tx) -> Payment {
    (tx.id(), tx.t_inputs.iter().map(|input| (input.tx, input.index)).collect())
}

#[test]
fn the_payment_relays_lock_takes_the_place_of_its_rival_once_it_has_come() {
    let (a, _, relays, [first, rival]) = locking("locks");
    let peer: SocketAddr = "127.0.0.1:9".parse().unwrap();
    let sent = |tx: &Tx| {
        let nonce = mempool::stamp(tx);
        a.take(Message::Tx(Box::new(Tx::decode(&tx.encode()).unwrap()), nonce), peer)
    };
    sent(&first).unwrap();
    let words = |tx: &Tx| lock(&a.locks).of(&named(tx)).len();
    assert_eq!(words(&first), 1, "this relay signs the first it sees, at once");
    assert_eq!(sent(&rival), Err(Clash));
    let (height, waits) = (a.height(), |tx: &Tx| lock(&a.pool).held(&tx.id()).is_some());
    let (id, coins) = named(&rival);
    a.signed_by(word(&relays[0], height, id, coins.clone()), None).unwrap();
    a.signed_by(word(&relays[0], height, first.id(), vec![([8; 64], 0)]), None).unwrap();
    a.signed_by(word(&relays[1], height, id, coins.clone()), None).unwrap();
    assert!(a.refuses(&[id]), "sent again it is not looked at");
    lock(&a.refused).clear();
    assert_eq!(sent(&rival), Err(Clash), "two relays of four lock nothing");
    let mut forged = word(&relays[2], height, id, coins.clone());
    forged.height += 1;
    assert!(a.signed_by(forged, Some(peer)).is_err(), "a height changed after signing");
    a.signed_by(word(&relays[2], height, id, coins.clone()), None).unwrap();
    assert_eq!((words(&rival), words(&first)), (3, 1), "a word that names other coins counts for nothing");
    assert!(waits(&first), "the words alone put nothing out");
    assert!(!a.refuses(&[id]), "the third word has it looked at again");
    let mut spoiled = Tx::decode(&rival.encode()).unwrap();
    spoiled.t_inputs[0].signature[9] ^= 1;
    assert!(sent(&spoiled).is_err() && waits(&first), "nor does a copy that breaks a rule");
    lock(&a.refused).clear();
    sent(&rival).unwrap();
    assert!(waits(&rival) && !waits(&first));
    assert_eq!(sent(&first), Err(Clash));
    assert_eq!(words(&rival), 3, "this relay gave its word to the other, and keeps it");
}

#[test]
fn two_payments_of_one_coin_signed_by_two_relays_each_lock_nothing_and_a_block_settles_it() {
    let (a, _, relays, [first, rival]) = locking("tie");
    let blocks: Vec<Block> = (0..a.height())
        .filter_map(|at| {
            let forks = lock(&a.forks);
            forks.block(&forks.at(usize::try_from(at).unwrap())?)
        })
        .collect();
    let (b, _) = node("tie-rival", &blocks);
    assert_eq!(a.height(), b.height());
    let own = (keys::node_name(a.identity.key()), Box::new(*a.identity.key()));
    lock(&b.known).extend(lock(&a.known).iter().cloned().chain([own]));
    let peer: SocketAddr = "127.0.0.1:9".parse().unwrap();
    let words = |node: &Test, tx: &Tx| lock(&node.locks).of(&named(tx)).len();
    let waits = |node: &Test, tx: &Tx| lock(&node.pool).held(&tx.id()).is_some();
    // One node has the one first, which it signs as a relay, and the other the rival.
    for (node, tx) in [(&a, &first), (&b, &rival)] {
        let copy = Tx::decode(&tx.encode()).unwrap();
        node.take(Message::Tx(Box::new(copy), mempool::stamp(tx)), peer).unwrap();
    }
    let word_a = Lock::clone(&lock(&a.locks).of(&named(&first))[0]);
    let said = |relay: usize, tx: &Tx| word(&relays[relay], a.height(), tx.id(), named(tx).1);
    for word in [word_a, said(0, &first), said(1, &rival), said(2, &rival)] {
        a.signed_by(word.clone(), None).unwrap();
        b.signed_by(word, None).unwrap();
    }
    for node in [&a, &b] {
        let bonded = lock(&node.forks).state().bonded();
        assert_eq!((words(node, &first), words(node, &rival)), (2, 2));
        assert!(lock(&node.locks).locked(&named(&first).1, &bonded).is_none());
    }
    assert!(waits(&a, &first) && !waits(&a, &rival) && waits(&b, &rival) && !waits(&b, &first));
    // The node that mines takes the one it has, and the other node the block, though two relays signed the rival.
    assert!(a.mine(&Miner::Shielded(Box::new(MINER.clone())), 1, &a.work).unwrap());
    let block = {
        let forks = lock(&a.forks);
        forks.block(&forks.state().tip()).unwrap()
    };
    assert!(block.txs.iter().map(Tx::id).eq([first.id()]));
    lock(&b.forks).add(&block, |_, _| [0; 32], now(), |_| true).unwrap();
    b.settled(&lock(&b.forks));
    for node in [&a, &b] {
        assert_eq!((words(node, &first), words(node, &rival)), (2, 0), "the one mined is held while its block is new");
        assert!(!waits(node, &first) && !waits(node, &rival));
    }
}

#[test]
fn words_that_come_after_a_payment_s_block_still_let_a_relay_sign_for_what_it_made() {
    let (a, _, relays, [first, _]) = locking("late");
    let peer: SocketAddr = "127.0.0.1:9".parse().unwrap();
    let sent = |tx: &Tx| a.take(Message::Tx(Box::new(Tx::decode(&tx.encode()).unwrap()), mempool::stamp(tx)), peer);
    sent(&first).unwrap();
    assert!(a.mine(&Miner::Shielded(Box::new(MINER.clone())), 1, &a.work).unwrap());
    // A payment of the coin the first made, in the newest block: this relay alone had signed the first.
    let payer = keys::transparent(&[5; 32], 0);
    let input = tx::TInput {
        tx: first.id(),
        index: 0,
        key: *payer.ml_dsa.verification_key.as_ref(),
        other: keys::t_other(&payer),
        signature: [0; keys::T_SIGNATURE],
        locked: None,
        fallback: None,
        multi: None,
    };
    let to = keys::t_address(&keys::transparent(&[7; 32], 0));
    let t_outputs = vec![tx::TOutput { value: money::COIN - 2 * tx::STEP, t_addr: to }];
    let (nullifiers, outputs, proof) = (vec![], vec![], vec![]);
    let mut next = Tx { nullifiers, outputs, proof, t_inputs: vec![input], t_outputs, ..payment(&a) };
    let id = next.id();
    next.t_inputs[0].signature = keys::t_sign(&payer, &id, [4; 32]);
    let words = |tx: &Tx| lock(&a.locks).of(&named(tx)).len();
    std::thread::sleep(Duration::from_millis(1_100));
    sent(&next).unwrap();
    assert_eq!(words(&next), 0, "its coin is new, and no lock is known on the payment that made it");
    // Two more relays' words on the first come after its block.
    for relay in &relays[..2] {
        a.signed_by(word(relay, a.height(), first.id(), named(&first).1), None).unwrap();
    }
    a.sign();
    assert_eq!(words(&next), 1, "the first is locked all the same, so what it made is signed for");
}

#[test]
fn a_relay_signs_no_payment_on_its_first_leg_and_waits_where_the_leg_ends() {
    let (a, _, relays, [tx, _]) = locking("leg");
    let nonce = mempool::stamp(&tx);
    let words = || lock(&a.locks).of(&named(&tx)).len();
    a.admit(Tx::decode(&tx.encode()).unwrap(), nonce, false).unwrap();
    a.sign();
    assert_eq!(words(), 0, "on its first leg");
    a.opens(&tx.id());
    a.sign();
    assert_eq!(words(), 0, "told to all a moment ago");
    let start = Instant::now();
    until(|| {
        a.sign();
        words() == 1
    });
    assert!(start.elapsed() >= Duration::from_millis(1_400));
    // Another relay's word ends the wait.
    let (a, _, _, [tx, _]) = locking("leg-2");
    a.admit(Tx::decode(&tx.encode()).unwrap(), mempool::stamp(&tx), false).unwrap();
    a.opens(&tx.id());
    let (id, coins) = named(&tx);
    a.signed_by(word(&relays[0], a.height(), id, coins), None).unwrap();
    a.sign();
    assert_eq!(lock(&a.locks).of(&named(&tx)).len(), 2);
}

/// Links a peer of `protocol` to the node at `at`: the link, to be kept, and all the peer hears.
fn hears(at: SocketAddr, protocol: u32, seed: u8) -> (TcpStream, Seal, Arc<Mutex<Vec<Message>>>) {
    let (mut stream, mut seal, mut open) = linked(at);
    let identity = keys::Identity::new([seed; 32]);
    let signature = Box::new(identity.sign(seal.name(), [1; 32]));
    seal.send(&mut stream, &Message::Am(Box::new(*identity.key()), signature, protocol).encode()).unwrap();
    let (heard, mut reading) = (Arc::new(Mutex::new(vec![])), stream.try_clone().unwrap());
    let keeps = heard.clone();
    thread::spawn(move || {
        while let Ok(bytes) = open.receive(&mut reading) {
            lock(&keeps).extend(Message::decode(&bytes));
        }
    });
    (stream, seal, heard)
}

#[test]
fn a_word_tells_no_one_which_nodes_hold_a_payment_on_its_first_leg() {
    let says = |leg: bool| {
        let (a, at, relays, [tx, _]) = locking(if leg { "holds" } else { "holds-not" });
        let (id, coins) = named(&tx);
        if leg {
            a.admit(Tx::decode(&tx.encode()).unwrap(), mempool::stamp(&tx), false).unwrap();
            lock(&a.stem).push((id, u64::MAX));
        }
        let (asked, _seal, first) = hears(at, peer::PROTOCOL, 21);
        let (_stream, _other, second) = hears(at, peer::PROTOCOL, 22);
        until(|| lock(&a.reads).len() == 2);
        lock(&a.reads).iter_mut().for_each(|reader| reader.1 = false);
        // The first names coins the payment does not spend, the others lock it.
        let other = (tx.t_inputs[0].tx, 1);
        let from = Some(asked.local_addr().unwrap());
        a.signed_by(word(&relays[0], a.height(), id, vec![other]), from).unwrap();
        for relay in &relays {
            a.signed_by(word(relay, a.height(), id, coins.clone()), from).unwrap();
        }
        let count = |heard: &Arc<Mutex<Vec<Message>>>| {
            let heard = lock(heard);
            let words = heard.iter().filter(|message| matches!(message, Message::Lock(_))).count();
            (words, heard.iter().filter(|message| matches!(message, Message::GetTx(_))).count())
        };
        let all = || [count(&first), count(&second)];
        until(|| all() == [(0, 1), (4, 0)]);
        // Once it is told to all, the word with other coins is forgotten and no other is taken.
        if leg {
            a.opens(&id);
            assert!(lock(&a.locks).of(&(id, vec![other])).is_empty() && lock(&a.locks).of(&(id, coins)).len() == 3);
        }
    };
    says(false);
    says(true);
}

#[test]
fn a_payment_in_the_open_ends_its_first_leg_where_its_packet_opens() {
    let (a, at, _, [tx, _]) = locking("opens");
    // Stamped before the links are made: a test's node waits less for a silent peer than a stamp can take.
    let (id, nonce) = (tx.id(), mempool::stamp(&tx));
    let (chosen, _seal, first) = hears(at, peer::PROTOCOL, 21);
    let (_stream, _other, second) = hears(at, peer::PROTOCOL, 22);
    until(|| lock(&a.peers).len() == 2);
    // The peer this node would hand it on to, in an epoch in which it hands on.
    lock(&a.book).dialed.push(chosen.local_addr().unwrap());
    let have = |heard: &Mutex<Vec<Message>>| lock(heard).iter().any(|message| matches!(message, Message::Have(_)));
    a.stemmed(Message::Stem(Box::new(tx), nonce), Some("10.0.0.9:1".parse().unwrap()), false).unwrap();
    until(|| have(&first) && have(&second));
    assert!(lock(&a.stem).is_empty() && lock(&a.pool).held(&id).is_some());
}

#[test]
fn a_node_that_asks_for_a_payment_it_holds_on_its_first_leg_then_tells_of_it_as_any_other() {
    let says = |leg: bool| {
        let (a, at, _, [tx, _]) = locking(if leg { "goes-on" } else { "goes-on-not" });
        let (id, nonce) = (tx.id(), mempool::stamp(&tx));
        let copy = || Tx::decode(&tx.encode()).unwrap();
        if leg {
            a.admit(copy(), nonce, false).unwrap();
            lock(&a.stem).push((id, u64::MAX));
        }
        let (mut stream, mut seal, first) = hears(at, peer::PROTOCOL, 21);
        let (_stream, _other, second) = hears(at, peer::PROTOCOL, 22);
        until(|| lock(&a.peers).len() == 2);
        let heard = |by: &Mutex<Vec<Message>>, kind: fn(&Message) -> bool| lock(by).iter().any(kind);
        seal.send(&mut stream, &Message::Have(id).encode()).unwrap();
        until(|| heard(&first, |message| matches!(message, Message::GetTx(_))));
        seal.send(&mut stream, &Message::Tx(Box::new(copy()), nonce).encode()).unwrap();
        until(|| heard(&second, |message| matches!(message, Message::Have(_))));
        assert!(lock(&a.stem).is_empty() && !heard(&first, |message| matches!(message, Message::Have(_))));
        // As a relay it signs at once, and the payment is served to who asks.
        until(|| lock(&a.locks).of(&named(&tx)).len() == 1);
    };
    says(false);
    says(true);
}

/// A private payment's proof is checked with the chain let go, a waiting one's and a block's: here a proof
/// holds only while the chain can be taken.
#[test]
fn proofs_are_checked_with_the_chain_let_go() {
    static NODE: std::sync::OnceLock<Arc<Test>> = std::sync::OnceLock::new();
    let proof_ok: ProofOk = |_| NODE.get().is_some_and(|node| node.forks.try_lock().is_ok());
    let (a, _) = checking("aside", &mine(FUNDED), proof_ok);
    assert!(NODE.set(Arc::clone(&a)).is_ok());
    let tx = payment(&a);
    a.admit(Tx::decode(&tx.encode()).unwrap(), mempool::stamp(&tx), false).unwrap();

    // A block with a payment the mempool does not hold.
    let mut tx = payment(&a);
    tx.nullifiers = vec![[3; 64], [4; 64]];
    let state = lock(&a.forks).state().clone();
    let height = state.height();
    let time = dated(height);
    let header = Header {
        aux: vec![],
        version: state::VERSION,
        height,
        prev: state.tip(),
        time,
        difficulty: state.difficulty(time),
        tree: state.tree_after(std::slice::from_ref(&tx)).unwrap(),
        txs: [0; 64],
        nonce: 0,
    };
    let coinbase = coinbase::pay(height, &[(MINER.clone(), money::reward(height) + tx.fee)], [1; 32]);
    let mut b = Block { header, coinbase, reports: vec![], wrongs: vec![], txs: vec![tx], merge: vec![] };
    b.header.txs = b.txs_root();
    let mut forks = a.chain_after(Block::decode(&b.encode()));
    assert_eq!(forks.add(&b, |_, _| [0; 32], now(), |asked| a.proven(asked)), Ok(true));
    // Checked under the lock, the same block's proof fails: at another node, with this one's chain held.
    let (c, _) = checking("aside-under", &mine(FUNDED), proof_ok);
    assert!(c.chain().add(&b, |_, _| [0; 32], now(), |asked| c.proven(asked)).is_err());
    drop(forks);
}

#[test]
fn a_copy_of_a_payment_held_on_its_first_leg_is_checked_as_if_it_were_not_held() {
    static CHECKED: AtomicU64 = AtomicU64::new(0);
    let proof_ok: ProofOk = |proved| {
        CHECKED.fetch_add(1, Relaxed);
        matches!(proved, Proved::Tx(tx, _) if tx.proof == [1])
    };
    let holder = |name: &str| {
        let (a, at) = checking(name, &mine(2), proof_ok);
        let tx = payment(&a);
        a.admit(Tx::decode(&tx.encode()).unwrap(), mempool::stamp(&tx), false).unwrap();
        lock(&a.stem).push((tx.id(), u64::MAX));
        CHECKED.store(0, Relaxed);
        (a, at, tx)
    };
    let from: SocketAddr = "10.0.0.9:1".parse().unwrap();
    // The ID does not cover the proof: a copy with another is no reason to end the leg.
    let (a, _, mut tx) = holder("leg-spoiled");
    tx.proof = vec![2];
    let nonce = mempool::stamp(&tx);
    let id = tx.id();
    assert!(a.handed_over(from, Message::Tx(Box::new(tx), nonce), false).is_err());
    assert!(a.banned(from) && a.stemming() == [id] && lock(&a.pool).held(&id).is_some());
    let (a, at, tx) = holder("leg-whole");
    let nonce = mempool::stamp(&tx);
    let (_stream, _seal, heard) = hears(at, peer::PROTOCOL, 21);
    until(|| lock(&a.peers).len() == 1);
    a.handed_over(from, Message::Tx(Box::new(tx), nonce), false).unwrap();
    until(|| lock(&heard).iter().any(|message| matches!(message, Message::Have(_))));
    assert!(CHECKED.load(Relaxed) == 1 && a.stemming().is_empty());
}

#[test]
fn a_relay_that_cannot_read_what_it_signed_signs_nothing_for_a_day_from_the_end_of_the_chain() {
    let (a, _, _, [tx, _]) = locking("unread");
    a.admit(Tx::decode(&tx.encode()).unwrap(), mempool::stamp(&tx), true).unwrap();
    let dir = std::env::temp_dir().join(format!("coin-node-{}-unread-file", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("locks"), [0; 7]).unwrap();
    *lock(&a.locks) = Locks::open(&dir);
    a.sign();
    assert!(lock(&a.locks).unread(), "its last block is an old one: the chain is still to come");
    assert!(a.mine(&Miner::Shielded(Box::new(MINER.clone())), 1, &a.work).unwrap());
    a.sign();
    a.sign();
    assert!(!lock(&a.locks).unread() && lock(&a.locks).all().is_empty());
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn a_node_of_an_older_protocol_loses_its_link_and_one_of_this_is_sent_a_relay_s_word() {
    let (a, at, relays, [tx, rival]) = locking("versions");
    let (_old, _old_seal, old) = hears(at, peer::OLDEST - 1, 21);
    let (_new, _new_seal, new) = hears(at, peer::PROTOCOL, 22);
    until(|| lock(&a.peers).len() == 1 && lock(&a.reads).len() == 1);
    let (id, coins) = named(&tx);
    a.signed_by(word(&relays[0], a.height(), id, coins), None).unwrap();
    let locks = |heard: &Mutex<Vec<Message>>| {
        lock(heard).iter().filter(|message| matches!(message, Message::Lock(_) | Message::GetLocks)).count()
    };
    // A peer that joined is sent every word held as well, so the same one may come twice.
    until(|| locks(&new) > 0);
    let nonce = mempool::stamp(&rival);
    a.submit(rival, nonce).unwrap();
    let have = |heard: &Mutex<Vec<Message>>| lock(heard).iter().any(|message| matches!(message, Message::Have(_)));
    until(|| have(&new));
    assert_eq!((have(&old), locks(&old), lock(&a.peers).len()), (false, 0, 1));
}

#[test]
fn a_spoiled_copy_of_a_payment_does_not_have_the_payment_passed_over() {
    let good = |proved: Proved<'_>| matches!(proved, Proved::Tx(tx, _) if tx.proof == [1]);
    let (a, _) = made("spoiled", &[], good, |node| node);
    let from = SocketAddr::from(([127, 0, 0, 1], 9));
    let (tx, mut copy) = (payment(&a), payment(&a));
    copy.proof = vec![2];
    assert_eq!(copy.id(), tx.id(), "the ID leaves the proof out");
    let nonce = mempool::stamp(&copy);
    let sent = |tx: &Tx, nonce| a.take(Message::Tx(Box::new(Tx::decode(&tx.encode()).unwrap()), nonce), from);
    assert_eq!(sent(&copy, nonce), Err(Invalid(Reject::Proof)));
    assert!(sent(&copy, nonce).is_ok() && lock(&a.proofs).1 == 1, "sent again, it costs no second check");
    a.wait(tx.id(), from);
    assert_eq!(lock(&a.later).len(), 1, "the payment is asked for");
    assert_eq!(sent(&tx, mempool::stamp(&tx)), Ok(()));
    assert!(lock(&a.pool).held(&tx.id()).is_some(), "and taken");
}

#[test]
fn a_packets_payment_costs_the_relay_it_came_by_only_where_a_check_was_forced() {
    let good = |proved: Proved<'_>| matches!(proved, Proved::Tx(tx, _) if tx.proof == [1]);
    let (a, _) = checking("spoils", &mine(2), good);
    let (at, wrapped) = (SocketAddr::from(([10, 0, 0, 7], 1)), std::cell::Cell::new(0));
    // Each packet is another: one that comes twice is not opened.
    let came = |tx: &Tx, nonce| {
        wrapped.set(wrapped.get() + 1);
        let stem = Message::Stem(Box::new(Tx::decode(&tx.encode()).unwrap()), nonce).encode();
        let packet = route::wrap(&[a.hop()], &[], &stem, route::Kind::Packet, || [wrapped.get(); 32]).unwrap().0;
        assert!(a.packet(at, &packet, false));
        lock(&a.packets).iter().find(|(ip, ..)| *ip == at.ip()).map_or(0, |(.., count)| *count)
    };
    let tx = payment(&a);
    let nonce = mempool::stamp(&tx);
    assert_eq!((came(&tx, nonce), lock(&a.pool).held(&tx.id()).is_some()), (0, true));
    assert_eq!(came(&tx, nonce), 0, "sent again while it waits here");
    let places = || {
        let proofs = lock(&a.proofs);
        (proofs.1, proofs.2)
    };
    assert_eq!(places(), (1, 1), "the one taken in");
    let early = |n| Tx { not_before: a.height() + 1, nullifiers: vec![[n; 64], [n + 1; 64]], ..payment(&a) };
    assert_eq!(came(&early(3), mempool::stamp(&early(3))), 0, "a block early");
    let sent = Message::Tx(Box::new(early(7)), mempool::stamp(&early(7)));
    assert_eq!(a.take(sent, at), Err(Invalid(Reject::Early)));
    assert_eq!(places(), (1, 1), "no proof was checked for either, so their places are free again");
    let bare = Tx { nullifiers: vec![[5; 64], [6; 64]], ..payment(&a) };
    let unstamped = (0..u64::MAX).find(|nonce| !mempool::shows(&bare, *nonce)).unwrap();
    assert_eq!((came(&bare, unstamped), places()), (0, (1, 1)), "nor does it take a proof's place");
    let forged = Tx { proof: vec![2], ..bare };
    assert_eq!((came(&forged, mempool::stamp(&forged)), places()), (SPOILED, (2, 2)));
}

#[test]
fn a_posting_whose_owners_signature_alone_was_changed_does_not_have_the_posting_passed_over() {
    let (a, ..) = locking("posting");
    let from = SocketAddr::from(([127, 0, 0, 1], 9));
    let (relay, owner) = (keys::Identity::new([14; 32]), keys::transparent(&[6; 32], 0));
    let tx = posting(Tx { nullifiers: vec![[70; 64], [71; 64]], ..payment(&a) }, &relay, &owner);
    let mut copy = Tx::decode(&tx.encode()).unwrap();
    let Some(tx::Bond::Post { signature, .. }) = &mut copy.bond else { panic!("a posting") };
    signature[9] ^= 1;
    assert_eq!(copy.id(), tx.id(), "the ID leaves the owner's signature out");
    let nonce = mempool::stamp(&copy);
    let sent = |tx: &Tx, nonce| a.take(Message::Tx(Box::new(Tx::decode(&tx.encode()).unwrap()), nonce), from);
    assert_eq!(sent(&copy, nonce), Err(Invalid(Reject::Signature)));
    let checked = lock(&a.proofs).1;
    assert!(sent(&copy, nonce).is_ok() && lock(&a.proofs).1 == checked, "sent again, it costs no second check");
    assert_eq!(sent(&tx, mempool::stamp(&tx)), Ok(()));
    assert!(lock(&a.pool).held(&tx.id()).is_some(), "the posting itself is taken");
}

#[test]
fn a_merge_is_set_against_the_proofs_checked_here() {
    let (a, _) = node("agreed", &[]);
    let tx = payment(&a);
    let pruned = Tx::decode(&tx.light()).unwrap();
    let paid = [(&pruned, 0)];
    assert!(a.agreed(&paid, true) && !a.agreed(&paid, false), "nothing checked here: the merge decides");
    lock(&a.false_proofs).push_back((tx.id(), tx.proof_hash()));
    assert!(!a.agreed(&paid, true), "a merge that passes a proof that failed here is not followed");
}

#[test]
fn a_transaction_goes_to_one_peer_first_and_to_all_when_that_peer_says_nothing() {
    let dir = std::env::temp_dir().join(format!("coin-node-{}-stem", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let (work, ok): (Work, ProofOk) = (|_, _| [0; 32], |_| true);
    let mut a: Test = Node::open(&dir, false, work, ok).unwrap();
    // A node whose part this epoch is to hand transactions on.
    while a.part().is_multiple_of(FLUFF) {
        a.seed += 1;
    }
    let a = Arc::new(a);
    for b in mine(2) {
        lock(&a.forks).add(&b, |_, _| [0; 32], now(), |_| true).unwrap();
    }
    let (listener, listening) = (TcpListener::bind("127.0.0.1:0").unwrap(), a.clone());
    let a_at = listener.local_addr().unwrap();
    thread::spawn(move || listening.listen(&listener));
    // Two peers that only listen: one the node joins, one that joins the node. Each notes what it hears, and
    // says nothing but `Quiet`, as a node does, so it is not dropped as silent however slow the test runs.
    let hears = |mut stream: TcpStream, seal: Seal, mut open: Open| {
        let heard = Arc::new(Mutex::new(vec![]));
        let notes = heard.clone();
        stays(stream.try_clone().unwrap(), seal);
        thread::spawn(move || {
            while let Ok(bytes) = open.receive(&mut stream) {
                lock(&notes).push(bytes);
            }
        });
        heard
    };
    let chosen = TcpListener::bind("127.0.0.1:0").unwrap();
    let (joining, to) = (a.clone(), chosen.local_addr().unwrap().to_string());
    thread::spawn(move || joining.connect(&to));
    let mut stream = chosen.accept().unwrap().0;
    let (seal, open) = link::accept(&mut stream, [3; 32]).unwrap();
    let chosen = hears(stream, seal, open);
    let mut stream = TcpStream::connect(a_at).unwrap();
    let (seal, open) = link::connect(&mut stream, [7; 64]).unwrap();
    let joined = hears(stream, seal, open);
    // As `until`, but a wait that runs out says which it was and what the node and its peers had then.
    let state = || {
        let count = |by: &Mutex<Vec<Vec<u8>>>| lock(by).iter().filter_map(|bytes| Message::decode(bytes)).count();
        let (peers, dialed, stemmed) = (lock(&a.peers).len(), lock(&a.book).dialed.len(), lock(&a.stem).len());
        format!("peers {peers}, dialed {dialed}, stemmed {stemmed}, heard {} and {}", count(&chosen), count(&joined))
    };
    let wait = |what: &str, done: &dyn Fn() -> bool| {
        let start = Instant::now();
        while !done() {
            assert!(start.elapsed() < Duration::from_secs(30), "waiting for {what}: {}", state());
            thread::sleep(Duration::from_millis(10));
        }
    };
    wait("both peers", &|| lock(&a.peers).len() == 2 && lock(&a.book).dialed.len() == 1);
    let tx = payment(&a);
    let (id, nonce) = (tx.id(), mempool::stamp(&tx));
    let got = |by: &Mutex<Vec<Vec<u8>>>, kind: fn(&Message) -> bool| {
        lock(by).iter().filter_map(|bytes| Message::decode(bytes)).any(|message| kind(&message))
    };
    let stem: fn(&Message) -> bool = |message| matches!(message, Message::Stem(..));
    let have: fn(&Message) -> bool = |message| matches!(message, Message::Have(_));
    a.submit(tx, nonce).unwrap();
    // The peer the node chose is handed it; the peer that joined is told nothing.
    wait("the stem", &|| got(&chosen, stem));
    assert!(!got(&joined, have) && !got(&joined, stem) && !got(&chosen, have));
    // The chosen peer tells no one, so the node tells all itself.
    wait("the fluff", &|| got(&joined, have) && got(&chosen, have));
    assert!(lock(&a.stem).is_empty() && lock(&a.pool).held(&id).is_some());
}

#[test]
fn an_address_that_breaks_the_rules_is_banned_and_small_faults_fall_away() {
    let (a, _) = node("blame", &[]);
    let (bad, slow): (SocketAddr, SocketAddr) = ("10.0.0.1:1".parse().unwrap(), "10.0.0.2:1".parse().unwrap());
    a.blame(bad, BROKEN);
    assert!(!a.banned(bad));
    a.blame("10.0.0.1:2".parse().unwrap(), BROKEN);
    assert!(a.banned(bad), "two broken blocks, whatever the port");
    // Points below the ban fall by `FORGIVEN` a minute; a ban stays its day.
    a.blame(slow, BROKEN);
    lock(&a.blamed).iter_mut().for_each(|blamed| blamed.2 -= 5 * 60);
    a.blame(slow, BROKEN);
    assert!(!a.banned(slow) && a.banned(bad));
    a.blame(slow, FORGED);
    assert!(a.banned(slow));
    // A ban that ran out is forgotten: one more fault does not ban again.
    lock(&a.blamed).iter_mut().for_each(|blamed| blamed.2 -= BANNED);
    assert!(!a.banned(bad));
    a.blame(bad, BROKEN);
    assert!(!a.banned(bad));
}

#[test]
fn a_full_node_makes_room_by_the_most_crowded_part_and_keeps_peers_that_bring_blocks() {
    let (a, _) = node("room", &[]);
    let at = |text: &str| -> SocketAddr { text.parse().unwrap() };
    let (crowded, useful, lone) = (at("10.1.0.1:1"), at("10.1.0.2:1"), at("10.2.0.1:1"));
    let peers = [lone, useful, crowded];
    a.brought(useful);
    assert!(a.make_room(at("10.9.0.1:1"), &peers, &[]), "an idle peer of the most crowded part goes");
    a.brought(crowded);
    assert!(!a.make_room(at("10.9.0.1:1"), &peers, &[]), "none there is idle");
    assert!(!a.make_room(at("10.1.0.9:1"), &[lone, at("10.1.0.3:1")], &[]), "never for its own part");
}

#[test]
fn a_miner_does_not_mine_a_transaction_it_holds_on_its_first_leg() {
    let (a, _) = node("stem-mine", &mine(2));
    let tx = payment(&a);
    let nonce = mempool::stamp(&tx);
    a.submit(Tx::decode(&tx.encode()).unwrap(), nonce).unwrap();
    let mined = |a: &Test| {
        a.template(&Miner::Shielded(Box::new(MINER.clone())))
            .unwrap()
            .unwrap()
            .0
            .txs
            .iter()
            .any(|held| held.id() == tx.id())
    };
    assert!(mined(&a), "told to all, it is mined");
    lock(&a.stem).push((tx.id(), u64::MAX));
    assert!(!mined(&a), "on its first leg, a block of this node's would show where it came from");
}

#[test]
fn each_chunk_of_an_answer_passes_once_and_in_order() {
    let mut next = 0;
    assert!(passes(&mut next, 0) && passes(&mut next, 1));
    assert!(!passes(&mut next, 1), "a number twice");
    assert!(!passes(&mut next, 3), "a number ahead");
    assert!(!passes(&mut next, 0), "a number behind");
    assert!(passes(&mut next, 2) && next == 3);
}

/// A wallet's link to the node at `at`, which reads a test chain: no release's checkpoint is on it.
fn reader(at: SocketAddr) -> wallet::Node<TcpStream> {
    drawing(at, 7)
}

/// The same, whose packets and paths are drawn from `lot`: a relay opens the same packet once.
fn drawing(at: SocketAddr, lot: u8) -> wallet::Node<TcpStream> {
    let mut wallet = wallet::Node::connect(TcpStream::connect(at).unwrap(), [lot; 64]).unwrap();
    wallet.checkpoint = None;
    wallet
}

#[test]
fn a_wallet_reads_bare_to_the_checkpoint_and_leaves_a_chain_that_misses_it() {
    let blocks = mine(5);
    let (_a, at) = node("bare", &blocks);
    let seen: [u8; 80] = chain::monero::Seen::default().encode().try_into().unwrap();
    // The height read to, and how many headers' work was looked at.
    let read = |(height, id, seen)| {
        let mut wallet = reader(at);
        wallet.checkpoint = Some((height, id, seen, [0; 64]));
        let mut ledger = wallet::Ledger::new(wallet::Viewer::new(&[9; 32], 1));
        let worked = AtomicU64::new(0);
        let work = |_: &[u8; 32], _: &[u8]| {
            worked.fetch_add(1, Relaxed);
            [0; 32]
        };
        wallet.follow(&mut ledger, now, work).map(|_| (ledger.end.height, worked.into_inner()))
    };
    assert_eq!(read((4, blocks[4].header.id(), seen)).unwrap(), (5, 0), "every block to the checkpoint, bare");
    assert_eq!(read((2, blocks[2].header.id(), seen)).unwrap(), (5, 2), "above it each block's work is looked at");
    assert!(read((4, [1; 64], seen)).is_err(), "a chain that does not reach the ID built in");
}

#[test]
fn a_releases_checkpoint_is_made_over_every_headers_work() {
    let blocks = mine(wallet::UNDER + 6);
    let (_a, at) = node("checkpoint-made", &blocks);
    let seen: [u8; 80] = chain::monero::Seen::default().encode().try_into().unwrap();
    // The program that makes it carries a checkpoint of its own, at block 4.
    let link = || {
        let mut wallet = reader(at);
        wallet.checkpoint = Some((4, blocks[4].header.id(), seen, [0; 64]));
        Ok(wallet)
    };
    // A test chain's difficulty is 1, which every hash meets: what is counted is whose work was asked for.
    let (viewer, under) = (wallet::Viewer::new(&[9; 32], 1), chain::blob(&blocks[2].header));
    let (worked, asked) = (AtomicU64::new(0), AtomicU64::new(0));
    let work = |_: &[u8; 32], bytes: &[u8]| {
        worked.fetch_add(1, Relaxed);
        asked.fetch_add(u64::from(bytes == under), Relaxed);
        [0; 32]
    };
    let (there, tip, state) = wallet::checkpoint(link, &viewer, now, work).unwrap();
    assert_eq!(there.end.id, blocks[5].header.id(), "the block 288 under the last");
    assert!(tip > there.end.total, "the work at the last block, not at the checkpoint");
    assert_eq!(*state, *there.chained().encode());
    assert_eq!(asked.into_inner(), 2, "a block under the program's checkpoint, in the whole reading and the next");
    assert!(worked.into_inner() >= 2 * blocks.len() as u64 - wallet::UNDER - 2);
}

#[test]
fn a_reading_longer_than_a_block_may_be_ahead_takes_the_blocks_mined_meanwhile() {
    let (blocks, batch) = (mine(peer::BATCH as u64 + 2), peer::BATCH as u64);
    let (_a, at) = node("long", &blocks);
    // The clock when the reading starts is at the first answer's last block; its work takes till the chain's end.
    let (time, taken) = (|height: usize| blocks[height].header.time, AtomicU64::new(0));
    let early = time(peer::BATCH + 1) - chain::FUTURE_LIMIT - 1;
    let clock = || if taken.load(Relaxed) < batch - 1 { early } else { time(peer::BATCH + 1) };
    let work = |_: &[u8; 32], _: &[u8]| {
        taken.fetch_add(1, Relaxed);
        [0; 32]
    };
    let mut ledger = wallet::Ledger::new(wallet::Viewer::new(&[9; 32], 1));
    reader(at).follow(&mut ledger, clock, work).unwrap();
    assert_eq!(ledger.end.height, batch + 2);
}

#[test]
fn a_reading_that_is_stopped_goes_on_from_the_part_it_saved() {
    use wallet::{Ledger, PART, Viewer};
    static STOP: AtomicBool = AtomicBool::new(false);
    static END: AtomicU64 = AtomicU64::new(0);
    let blocks = mine(2 * PART + 100);
    let (_a, at) = node("part", &blocks);
    let (saved, taken) = (Arc::new(Mutex::new(vec![])), AtomicU64::new(0));
    let work = |_: &[u8; 32], _: &[u8]| {
        // The wallet locks a little past the second part.
        STOP.store(taken.fetch_add(1, Relaxed) == 2 * PART + 50, Relaxed);
        [0; 32]
    };
    let mut wallet = reader(at);
    wallet.halt = Some(|| STOP.load(Relaxed));
    let keeps = Arc::clone(&saved);
    wallet.part = Some(Box::new(move |view: &[u8]| lock(&keeps).push(view.to_vec())));
    let mut ledger = Ledger::new(Viewer::new(&[9; 32], 1));
    assert_eq!(wallet.follow(&mut ledger, now, work).unwrap_err().kind(), ErrorKind::Interrupted);
    // What it saved last is the chain to the second part, and a reading from it takes the rest alone.
    STOP.store(false, Relaxed);
    let views = std::mem::take(&mut *lock(&saved));
    let mut ledger = Ledger::decode(Viewer::new(&[9; 32], 1), views.last().unwrap()).unwrap();
    assert_eq!((views.len(), ledger.end.height), (2, 2 * PART + 1));
    let before = taken.load(Relaxed);
    let mut onward = reader(at);
    onward.end = Some(&END);
    onward.follow(&mut ledger, now, work).unwrap();
    assert_eq!(ledger.end.height, blocks.len() as u64);
    assert_eq!(taken.load(Relaxed) - before, 99, "none of the blocks read before");
    assert_eq!(END.load(Relaxed), blocks.len() as u64, "the node's last block, told as the reading goes");
    // A reading of a chain with no more work than the store's view holds saves nothing over it.
    let (mut lesser, keeps) = (reader(at), Arc::clone(&saved));
    lesser.part = Some(Box::new(move |view: &[u8]| lock(&keeps).push(view.to_vec())));
    lesser.floor = ledger.end.total;
    lesser.follow(&mut Ledger::new(Viewer::new(&[9; 32], 1)), now, work).unwrap();
    assert!(lock(&saved).is_empty());
}

#[test]
fn a_node_behind_the_wallets_view_is_waited_for_not_read_again_from_the_first_block() {
    use wallet::{Ledger, Viewer};
    let blocks = mine(5);
    let ((_a, a_at), (_b, b_at)) = (node("ahead", &blocks), node("follows", &blocks[..3]));
    let follow = |at, ledger: &mut Ledger| {
        let mut wallet = reader(at);
        wallet.follow(ledger, now, |_, _| [0; 32])
    };
    let mut ledger = Ledger::new(Viewer::new(&[9; 32], 1));
    follow(a_at, &mut ledger).unwrap();
    let end = (ledger.end.id, ledger.end.height);
    assert_eq!(follow(b_at, &mut ledger).unwrap_err().kind(), std::io::ErrorKind::WouldBlock);
    assert_eq!((ledger.end.id, ledger.end.height), end, "nothing taken from it");
    follow(a_at, &mut ledger).unwrap();
    assert_eq!(ledger.end.height, 5, "a node that holds the view's last block reads on as before");
}

#[test]
fn a_wallet_reads_the_chain_through_three_nodes() {
    use wallet::{Ledger, Viewer};
    let blocks = mine(5);
    let ((a, a_at), (b, b_at), (c, _)) =
        (node("through-a", &blocks), node("through-b", &blocks), node("through-c", &[]));
    joined(&b, a_at, &b, 5);
    joined(&c, b_at, &c, 5);
    until(|| lock(&a.routes).iter().any(|(.., on)| on.len() == 2) && lock(&b.routes).len() == 2);
    // The path's last answers from its own chain: the wallet reads all five blocks, and the first two nodes
    // keep a way back each while the answer may come.
    let mut wallet = reader(a_at);
    wallet.path = vec![a.hop(), b.hop(), c.hop()];
    let mut ledger = Ledger::new(Viewer::new(&[9; 32], 1));
    wallet.follow(&mut ledger, now, |_, _| [0; 32]).unwrap();
    assert_eq!((ledger.end.height, c.height()), (5, 5));
    assert!(!lock(&a.backs).is_empty() && !lock(&b.backs).is_empty() && lock(&c.backs).is_empty());
    // A chunk under a number no way back has is dropped, and the link stays.
    let mut stream = TcpStream::connect(a_at).unwrap();
    let (mut seal, mut open) = link::connect(&mut stream, [8; 64]).unwrap();
    seal.send(&mut stream, &Message::Back(1, 0, vec![0; route::CHUNK]).encode()).unwrap();
    seal.send(&mut stream, &Message::GetRoutes.encode()).unwrap();
    while !matches!(Message::decode(&open.receive(&mut stream).unwrap()), Some(Message::Paths(_))) {}
}

#[test]
fn a_wallet_reads_merged_blocks_through_three_nodes_in_answers_a_link_has_room_for() {
    use wallet::{Ledger, Viewer};
    let blocks = merged(mine(100), 540);
    let aux: usize = blocks.iter().map(|block| block.header.aux.len()).sum();
    assert!(aux > AHEAD, "{aux} bytes of Monero blocks, more than a relay holds for a link");
    let ((a, a_at), (b, b_at), (c, _)) = (node("aux-a", &blocks), node("aux-b", &blocks), node("aux-c", &blocks));
    joined(&b, a_at, &b, 100);
    joined(&c, b_at, &c, 100);
    until(|| lock(&a.routes).iter().any(|(.., on)| on.len() == 2) && lock(&b.routes).len() == 2);
    let mut wallet = reader(a_at);
    wallet.path = vec![a.hop(), b.hop(), c.hop()];
    let (mut ledger, under) = (Ledger::new(Viewer::new(&[9; 32], 1)), std::cell::Cell::new(0));
    let work = |key: &[u8; 32], _: &[u8]| {
        under.set(under.get() + u32::from(*key == [0xff; 32]));
        [0; 32]
    };
    wallet.follow(&mut ledger, now, work).unwrap();
    assert_eq!((ledger.end.height, under.get()), (100, 99), "each merged block's work under its Monero block's key");
    // Half of what a relay holds for a link, so that a question asked twice is answered too.
    let most = lock(&a.backs).iter().map(|way| way.6).max().unwrap() as usize;
    assert!(most * route::CHUNK <= AHEAD / 2, "{most} chunks in one answer");
    const { assert!(peer::BATCH * chain::HEADER <= AHEAD / 2, "the most headers one answer brings") };
}

#[test]
fn a_wallet_asks_through_three_nodes_as_often_as_it_likes() {
    let blocks = mine(5);
    let ((a, a_at), (b, b_at), (c, _)) = (node("often-a", &blocks), node("often-b", &blocks), node("often-c", &blocks));
    joined(&b, a_at, &b, 5);
    joined(&c, b_at, &c, 5);
    until(|| lock(&a.routes).iter().any(|(.., on)| on.len() == 2) && lock(&b.routes).len() == 2);
    let mut wallet = reader(a_at);
    wallet.path = vec![a.hop(), b.hop(), c.hop()];
    // More questions than ways back one peer has: its oldest goes for each new one.
    for _ in 0..=BACKS {
        assert_eq!(wallet.at_height(4).unwrap(), Some(blocks[4].header.id()));
    }
    assert_eq!((lock(&a.backs).len(), lock(&b.backs).len()), (BACKS, BACKS));
}

#[test]
fn a_question_a_path_does_not_answer_is_asked_again_by_a_new_middle_never_the_stalled_one() {
    use wallet::{Ledger, Viewer};
    let blocks = mine(5);
    let ((a, a_at), (b, b_at), (c, c_at)) =
        (node("again-a", &blocks), node("again-b", &blocks), node("again-c", &blocks));
    joined(&b, a_at, &b, 5);
    joined(&c, b_at, &c, 5);
    joined(&c, a_at, &c, 5);
    let keys = [a.hop(), b.hop(), c.hop()];
    let way = |from: &route::Hop, on: &route::Hop| {
        lock(&a.routes).iter().any(|(_, hop, ways)| hop == from && ways.contains(on))
    };
    until(|| way(&keys[1], &keys[2]) && way(&keys[2], &keys[1]));
    // The first way goes on to a relay the first does not know, which drops the question without a word.
    let mut wallet = reader(a_at);
    let gone = ([3; 32], route::Keys::new([3; 64], [3; 32]).public());
    wallet.path = vec![keys[0], gone, keys[2]];
    let notice = |node: &Test, place: SocketAddr, bond: u8| Notice {
        key: Box::new(*node.identity.key()),
        bond: [bond; 64],
        place,
        route: node.hop().1,
        time: now(),
        signature: Box::new([0; peer::AM_SIGNATURE]),
    };
    wallet.others = vec![notice(&b, b_at, 1), notice(&c, c_at, 2)];
    wallet.arrives = Some(wallet::arrives);
    let (mut ledger, started) = (Ledger::new(Viewer::new(&[9; 32], 1)), Instant::now());
    wallet.follow(&mut ledger, now, |_, _| [0; 32]).unwrap();
    assert_eq!(ledger.end.height, 5, "read by the second way");
    assert!(started.elapsed() >= Duration::from_secs(3), "after the first was given its time");
    // The only path that shares no link with the first and gives no relay both ends: a new middle, the same last.
    assert_eq!(wallet.path, [keys[0], keys[1], keys[2]]);
}

#[test]
fn a_block_a_last_relay_no_longer_keeps_is_read_by_another_last_and_the_view_stands_with_none_left() {
    use wallet::{Ledger, Viewer};
    let blocks = mine(40);
    let place = "127.0.0.1:1".parse().unwrap();
    let nodes = ["lacks-a", "lacks-b", "lacks-c", "lacks-d", "lacks-e"]
        .map(|name| made(name, &blocks, |_| true, |node| node.relaying((name == "lacks-a").then_some(place))));
    for (from, to) in [(1, 0), (3, 0), (4, 0), (2, 1), (3, 1), (4, 1), (3, 2), (4, 2), (4, 3)] {
        joined(&nodes[from].0, nodes[to].1, &nodes[from].0, 40);
    }
    let keys = nodes.each_ref().map(|(node, _)| node.hop());
    until(|| {
        let routes = lock(&nodes[0].0.routes);
        let way = |from: usize, on| routes.iter().any(|(_, hop, ways)| *hop == keys[from] && ways.contains(&keys[on]));
        [(1, 2), (1, 3), (1, 4), (3, 2), (3, 4), (4, 2), (4, 3)].into_iter().all(|(from, on)| way(from, on))
    });
    // A node keeps no block of the second half: a wallet's second question asks for some.
    let half = |name: &str| {
        let dir = std::env::temp_dir().join(format!("coin-node-{}-{name}", std::process::id()));
        let mut files = std::fs::read_dir(dir).unwrap().map(|file| file.unwrap().path());
        let blocks = files.find(|file| file.extension().is_some_and(|of| of == "blocks")).unwrap();
        let file = std::fs::OpenOptions::new().write(true).open(blocks).unwrap();
        file.set_len(file.metadata().unwrap().len() / 2).unwrap();
    };
    let read = |lot: u8, others: &[usize], meanwhile: &dyn Fn()| {
        let mut wallet = drawing(nodes[0].1, lot);
        // A peer as quiet as this one, late answers awaited, would be dropped after `HUSHED`.
        wallet.client().unwrap();
        wallet.path = keys[..3].to_vec();
        for (node, place) in others.iter().map(|at| &nodes[*at]) {
            noticed(node, node, *place);
            wallet.others.extend(lock(&node.notices).pop());
        }
        wallet.arrives = Some(wallet::arrives);
        let (mut ledger, worked) = (Ledger::new(Viewer::new(&[9; 32], 1)), AtomicU64::new(0));
        let work = |_: &[u8; 32], _: &[u8]| {
            // Near the end of the first question's blocks: the second is asked next.
            if worked.fetch_add(1, Relaxed) == 14 {
                meanwhile();
            }
            [0; 32]
        };
        let read = wallet.follow(&mut ledger, now, work).map(drop).map_err(|e| e.kind());
        (read, ledger.end.height, wallet.path)
    };
    half("lacks-c");
    // The same first and middle, which knows the first and so is never the last.
    let on = [keys[0], keys[1], keys[3]];
    assert_eq!(read(1, &[1, 2, 3], &|| ()), (Ok(()), 40, on.to_vec()), "read on by the other last");
    // The first way answers late, once the question went by a second one, whose middle keeps the way back for it, and
    // that one later still: the last that lacks the block is put out, not the second way's, which is another, as the
    // first is not among those drawn from.
    let late = || {
        let held = Arc::new(std::sync::Barrier::new(4));
        for (at, later) in [(2, 0), (3, 700), (4, 700)] {
            let (node, middles) = (nodes[at].0.clone(), [3, 4].map(|at: usize| nodes[at].0.clone()));
            let holds = Arc::clone(&held);
            thread::spawn(move || {
                let _chain = lock(&node.forks);
                holds.wait();
                until(|| middles.iter().any(|middle| !lock(&middle.backs).is_empty()));
                thread::sleep(Duration::from_millis(later));
            });
        }
        held.wait();
    };
    let (read_on, height, by) = read(2, &[1, 3, 4], &late);
    assert_eq!((read_on, height), (Ok(()), 40), "read on after a late answer");
    assert!(by[1] != keys[1] && by[2] != keys[2], "by a middle and a last drawn anew");
    half("lacks-d");
    // The blocks to 20 are still kept, so they are given with the answer that lacks the rest.
    assert_eq!(read(3, &[1, 2, 3], &|| ()), (Err(ErrorKind::NotFound), 20, on.to_vec()), "nothing read is lost");
}

#[test]
fn a_wrapped_transaction_passes_two_nodes_that_cannot_read_it() {
    let blocks = mine(2);
    let ((a, a_at), (b, b_at), (c, _)) = (node("wraps-a", &blocks), node("wraps-b", &blocks), node("wraps-c", &blocks));
    // Stamped before the nodes meet: a stamp can take seconds, in which the last would find the first and
    // hand the transaction on to it.
    let tx = payment(&a);
    let nonce = mempool::stamp(&tx);
    joined(&b, a_at, &b, 2);
    joined(&c, b_at, &c, 2);
    // Each node says its key and its peers' keys, so the first knows the way on from the second. The last may join
    // the first too, and the ways are in no order.
    let keys = [a.hop(), b.hop(), c.hop()];
    until(|| lock(&a.routes).iter().any(|(_, hop, on)| *hop == keys[1] && on.contains(&keys[2])));
    // A wallet's part: it asks the node for the ways on, wraps for the three in turn, and sends.
    let mut stream = TcpStream::connect(a_at).unwrap();
    let (mut seal, mut open) = link::connect(&mut stream, [7; 64]).unwrap();
    seal.send(&mut stream, &Message::GetRoutes.encode()).unwrap();
    let ways = loop {
        if let Some(Message::Paths(ways)) = Message::decode(&open.receive(&mut stream).unwrap()) {
            break ways;
        }
    };
    assert_eq!(ways[0], [keys[0]]);
    let on = ways.iter().find(|way| way[0] == keys[1]).expect("the way on from the second");
    assert!(on[1..].contains(&keys[2]), "the second node's peers are named");
    let stem = Message::Stem(Box::new(Tx::decode(&tx.encode()).unwrap()), nonce).encode();
    seal.send(
        &mut stream,
        &Message::Packet(route::wrap(&keys, &[], &stem, route::Kind::Packet, || [5; 32]).unwrap().0).encode(),
    )
    .unwrap();
    // The last reads it and takes it; the two before it handed on what they could not read.
    until(|| lock(&c.pool).held(&tx.id()).is_some());
    // A packet wrapped for no one here is dropped, and the link stays.
    let stray =
        route::wrap(&[([4; 32], route::Keys::new([4; 64], [4; 32]).public())], &[], &stem, route::Kind::Packet, || {
            [5; 32]
        })
        .unwrap()
        .0;
    seal.send(&mut stream, &Message::Packet(stray).encode()).unwrap();
    seal.send(&mut stream, &Message::GetRoutes.encode()).unwrap();
    while !matches!(Message::decode(&open.receive(&mut stream).unwrap()), Some(Message::Paths(_))) {}
    let peer = "10.0.0.1:1".parse().unwrap();
    // Proofs are checked up to a count a minute: half of it for peers that came, all of it for those the
    // node chose, and its own always.
    let (came, chosen, id) = (peer, "10.0.0.2:1".parse().unwrap(), [9; 64]);
    lock(&a.book).dialed.push(chosen);
    *lock(&a.proofs) = (now(), 0, 0);
    assert!((0..PROOFS / 2).all(|_| a.budgeted(&id, Some(came))) && !a.budgeted(&id, Some(came)));
    assert!((0..PROOFS / 2).all(|_| a.budgeted(&id, Some(chosen))) && !a.budgeted(&id, Some(chosen)));
    assert!(a.budgeted(&id, None) && c.budgeted(&tx.id(), Some(came)), "its own, and one held, are not counted out");
    // A peer's packets are opened up to a count a minute, and no further, whatever its port.
    assert!((0..PACKETS).all(|_| a.counted(peer, 1)) && !a.counted(peer, 1));
    assert!(!a.counted(SocketAddr::new(peer.ip(), peer.port() + 1), 1), "a new link starts no new count");
    // A refused transaction from a packet costs `SPOILED`.
    let other: SocketAddr = "10.0.0.9:1".parse().unwrap();
    assert!((0..PACKETS / SPOILED).all(|_| a.counted(other, SPOILED)) && !a.counted(other, 1));
}

/// A notice for `node` as a relay, held by `by` as if the chain stood behind it: its keys and nothing else true.
fn noticed(by: &Test, node: &Test, place: SocketAddr) {
    let key = Box::new(*node.identity.key());
    let (route, signature) = (node.hop().1, Box::new([0; peer::AM_SIGNATURE]));
    let notice = Notice { key, bond: [0; 64], place, route, time: now(), signature };
    lock(&by.notices).push(notice);
}

#[test]
fn a_relays_notice_goes_with_its_last_link_and_not_with_a_second_one() {
    let blocks = mine(2);
    let ((a, _), (b, b_at)) = (node("second-link-a", &blocks), node("second-link-b", &blocks));
    noticed(&a, &b, b_at);
    let name = keys::node_name(b.identity.key());
    let [first, second] = [1, 2].map(|port| SocketAddr::from(([127, 0, 0, 1], port)));
    lock(&a.who).extend([(first, name), (second, name)]);
    a.left(second);
    assert_eq!(lock(&a.notices).len(), 1, "the first link stands");
    assert!(lock(&a.gone).is_empty() && a.next(&name) == Some(first));
    a.left(first);
    assert!(lock(&a.notices).is_empty() && lock(&a.gone).len() == 1);
}

#[test]
fn a_relay_keeps_its_key_for_packets_while_its_link_is_away() {
    let blocks = mine(2);
    let ((a, _), (b, b_at), (c, _)) = (node("key-a", &blocks), node("key-b", &blocks), node("key-c", &blocks));
    noticed(&a, &b, b_at);
    let link = SocketAddr::from(([127, 0, 0, 1], 1));
    a.showed(link, keys::node_name(b.identity.key()));
    let own = lock(&a.notices)[0].clone();
    let copy = Notice { key: Box::new(*c.identity.key()), ..own.clone() };
    assert!(a.copies(&copy) && !a.copies(&own), "while its link stands");
    a.left(link);
    assert!(lock(&a.notices).is_empty() && a.copies(&copy) && !a.copies(&own), "and while it is away");
    lock(&a.gone)[0].1.time = now() - 3 * NOTICE - 1;
    assert!(!a.copies(&copy), "not for longer than its notice would have stood");
}

#[test]
fn a_relays_notice_comes_back_when_a_link_shows_its_name() {
    let blocks = mine(2);
    let ((a, _), (b, b_at)) = (node("back-a", &blocks), node("back-b", &blocks));
    noticed(&a, &b, b_at);
    let name = keys::node_name(b.identity.key());
    let [first, second, other] = [1, 2, 3].map(|port| SocketAddr::from(([127, 0, 0, 1], port)));
    a.showed(first, name);
    // The second link stands, but has not shown whose it is when the first ends.
    a.left(first);
    a.showed(other, [9; 32]);
    assert!(lock(&a.notices).is_empty(), "another node's link brings nothing back");
    a.showed(second, name);
    assert!(lock(&a.notices).len() == 1 && a.next(&name) == Some(second));
    // A relay started again has a later one, which is taken within the minute, once; no older one is.
    let mut notice = lock(&a.notices)[0].clone();
    assert!(!a.later(&name, &notice));
    (notice.time, notice.route) = (notice.time + 1, a.hop().1);
    assert!(a.later(&name, &notice));
    lock(&a.gone).clear();
    assert!(!a.later(&name, &notice));
    // A later one that came while its link was away stands.
    a.left(second);
    lock(&a.notices).push(notice.clone());
    a.showed(first, name);
    assert_eq!(*lock(&a.notices), [notice.clone()], "with its new key for packets");
    // One whose key for packets another relay names by then stays aside.
    a.left(first);
    noticed(&a, &a, b_at);
    lock(&a.notices)[0].route = notice.route;
    a.showed(second, name);
    assert_eq!(lock(&a.notices).len(), 1);
}

#[test]
fn of_two_links_to_a_node_the_one_that_stays_is_taken() {
    let ((a, _), name, place) = (node("two-links", &mine(1)), [7; 32], SocketAddr::from(([127, 0, 0, 1], 9)));
    let [theirs, ours] = [1, 2].map(|port| SocketAddr::from(([127, 0, 0, 1], port)));
    for links in [[theirs, ours], [ours, theirs]] {
        *lock(&a.who) = links.map(|at| (at, name)).to_vec();
        let taken = |number: Option<u64>| {
            let mut book = lock(&a.book);
            book.dialed = vec![ours];
            book.linked = vec![(ours, ours, None)];
            book.linked.extend(number.map(|number| (theirs, place, Some(number))));
            drop(book);
            a.next(&name)
        };
        assert_eq!(taken(Some(0)), Some(theirs), "the other node refuses the link this one made");
        assert_eq!(taken(None), Some(links[0]), "no number said: the first stands, a later one may be refused");
        assert_eq!(taken(Some(u64::MAX)), Some(ours), "theirs is refused here");
    }
    *lock(&a.who) = vec![(theirs, name)];
    lock(&a.book).dialed.clear();
    assert_eq!(a.next(&name), Some(theirs), "one link is the one");
    lock(&a.book).linked.clear();
    lock(&a.who).push((ours, name));
    assert_eq!(a.next(&name), Some(theirs), "with no number said and neither made here, the first");
    assert_eq!(a.next(&[8; 32]), None);
}

#[test]
fn a_pinned_peer_refused_a_place_after_it_showed_its_name_leaves_none() {
    let ((a, _), (_b, b_at), (c, _)) = (node("no-place-a", &[]), node("no-place-b", &[]), node("no-place-c", &[]));
    let dialing = a.clone();
    thread::spawn(move || dialing.connect(&b_at.to_string()));
    until(|| lock(&a.peers).len() == 1);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let place = format!("{}={}", listener.local_addr().unwrap(), hex(&keys::node_name(c.identity.key())));
    let refused = thread::scope(|scope| {
        let dial = scope.spawn(|| a.connect(&place));
        let (mut stream, _) = listener.accept().unwrap();
        let (mut seal, _) = link::accept(&mut stream, [1; 32]).unwrap();
        // The last places go while the handshake runs: what it was let in by no longer holds at its end.
        let link = lock(&a.peers)[0].1.clone();
        lock(&a.peers).extend((1..=31).map(|port| (SocketAddr::from(([127, 0, 0, 1], port)), link.clone())));
        say(&c.identity, &mut seal, &mut stream).unwrap();
        dial.join().unwrap()
    });
    assert_eq!(refused.kind(), ErrorKind::ConnectionRefused);
    assert_eq!(a.next(&keys::node_name(c.identity.key())), None);
    assert!(!a.reads(&listener.local_addr().unwrap()), "nor as one that reads relays' words");
}

#[test]
fn a_relays_guards_last_a_restart_60_days_and_their_notices_being_away() {
    let dir = std::env::temp_dir().join(format!("coin-node-{}-guards", std::process::id()));
    _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let relays: Vec<[u8; 32]> = (1..=5).map(|i| [i; 32]).collect();
    let mut kept = guards(&dir);
    assert!(kept.is_empty(), "no file yet");
    assert!(guarded(&mut kept, &relays, &relays) && kept.len() == GUARDS);
    let first = kept.clone();
    // With no notice here, as after a start, none is dropped, and none drawn for one that is away.
    assert!(!guarded(&mut kept, &relays, &[]) && !guarded(&mut kept, &relays, &relays) && kept == first);
    // One with no bond left is drawn again, and one 60 days old; the others stay.
    let left: Vec<_> = relays.iter().copied().filter(|name| *name != first[0].0).collect();
    assert!(guarded(&mut kept, &left, &left) && kept.len() == GUARDS && kept[..2] == first[1..]);
    kept[0].1 = now() - GUARD;
    let second = kept[1];
    assert!(guarded(&mut kept, &left, &left) && kept.len() == GUARDS && kept[0] == second);
    // The file gives back what was kept, none from a broken line, and none drawn later than now.
    let line = |(name, drawn): &Guard| format!("{} {drawn}\n", hex(name));
    let text = format!("é\n{} x\n{}{} {}\n", hex(&[9; 32]), line(&first[0]), hex(&[8; 32]), u64::MAX);
    std::fs::write(dir.join("guards"), text).unwrap();
    let (work, ok): (Work, ProofOk) = (|_, _| [0; 32], |_| true);
    let node: Test = Node::open(&dir, false, work, ok).unwrap();
    let read = lock(&node.guards.1).clone();
    assert_eq!((read.len(), read[0], read[1].0), (2, first[0], [8; 32]));
    assert!(read[1].1 <= now());
    drop(node);
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn a_wrapped_transaction_comes_back_to_the_node_that_handed_it_on() {
    let blocks = mine(2);
    let ((a, a_at), (b, _)) = (node("back-a", &blocks), node("back-b", &blocks));
    let tx = payment(&a);
    let nonce = mempool::stamp(&tx);
    joined(&b, a_at, &b, 2);
    until(|| lock(&a.routes).len() == 1);
    // A wallet at the first of two nodes wraps for both: the second reads the transaction, and its one
    // peer is the node that handed the packet on, which mines and has not seen it.
    let mut stream = TcpStream::connect(a_at).unwrap();
    let (mut seal, _open) = link::connect(&mut stream, [7; 64]).unwrap();
    let stem = Message::Stem(Box::new(Tx::decode(&tx.encode()).unwrap()), nonce).encode();
    let keys = [a.hop(), b.hop()];
    seal.send(
        &mut stream,
        &Message::Packet(route::wrap(&keys, &[], &stem, route::Kind::Packet, || [5; 32]).unwrap().0).encode(),
    )
    .unwrap();
    until(|| lock(&a.pool).held(&tx.id()).is_some());
}

#[test]
fn a_peer_s_routes_after_its_name_wait_for_the_name_behind_the_chain() {
    let (a, a_at) = node("named-a", &mine(2));
    let (mut stream, mut seal, _open) = linked(a_at);
    let peer = stream.local_addr().unwrap();
    until(|| a.link(peer).is_some());
    let identity = keys::Identity::new([9; 32]);
    let hop = (keys::node_name(identity.key()), [3; route::KEY]);
    // The chain's thread is held behind a question of the chain, so the name waits there; the paths sent after
    // it are read by that name, and wait for it.
    let held = a.chain();
    seal.send(&mut stream, &Message::GetHeaders(vec![]).encode()).unwrap();
    let signature = Box::new(identity.sign(seal.name(), [1; 32]));
    seal.send(&mut stream, &Message::Am(Box::new(*identity.key()), signature, peer::PROTOCOL).encode()).unwrap();
    seal.send(&mut stream, &Message::Routes(vec![hop]).encode()).unwrap();
    stays(stream, seal);
    thread::sleep(Duration::from_millis(500));
    assert!(lock(&a.routes).is_empty(), "taken before the name");
    drop(held);
    until(|| lock(&a.routes).len() == 1);
}

#[test]
fn a_peer_that_names_itself_again_holds_back_none_of_its_route_messages() {
    let (a, a_at) = node("renamed-a", &mine(2));
    let (mut stream, mut seal, _open) = linked(a_at);
    let identity = keys::Identity::new([9; 32]);
    let (name, signature) = (keys::node_name(identity.key()), identity.sign(seal.name(), [1; 32]));
    let am = Message::Am(Box::new(*identity.key()), Box::new(signature), peer::PROTOCOL).encode();
    seal.send(&mut stream, &am).unwrap();
    until(|| lock(&a.who).iter().any(|(_, who)| *who == name));
    let held = a.chain();
    seal.send(&mut stream, &Message::GetHeaders(vec![]).encode()).unwrap();
    for _ in 0..50 {
        seal.send(&mut stream, &am).unwrap();
    }
    seal.send(&mut stream, &Message::Routes(vec![(name, [3; route::KEY])]).encode()).unwrap();
    stays(stream, seal);
    until(|| lock(&a.routes).len() == 1);
    drop(held);
}

#[test]
fn a_packet_goes_on_while_its_link_waits_for_the_chain() {
    let blocks = mine(2);
    let ((a, a_at), (b, b_at), (c, _)) = (node("held-a", &blocks), node("held-b", &blocks), node("held-c", &blocks));
    let tx = payment(&a);
    let nonce = mempool::stamp(&tx);
    joined(&b, a_at, &b, 2);
    joined(&c, b_at, &c, 2);
    let keys = [a.hop(), b.hop(), c.hop()];
    until(|| lock(&a.routes).iter().any(|(_, hop, on)| *hop == keys[1] && on.contains(&keys[2])));
    let mut stream = TcpStream::connect(a_at).unwrap();
    let (mut seal, _open) = link::connect(&mut stream, [7; 64]).unwrap();
    let wallet = stream.local_addr().unwrap();
    until(|| a.link(wallet).is_some());
    // The first node's chain is held, as by a block being checked, and the link's handler is behind it with a
    // question of the chain: the packet that comes after on the same link goes on all the same.
    let held = a.chain();
    seal.send(&mut stream, &Message::GetHeaders(vec![]).encode()).unwrap();
    let stem = Message::Stem(Box::new(Tx::decode(&tx.encode()).unwrap()), nonce).encode();
    let packet = route::wrap(&keys, &[], &stem, route::Kind::Packet, || [5; 32]).unwrap().0;
    let sent = Instant::now();
    seal.send(&mut stream, &Message::Packet(packet).encode()).unwrap();
    until(|| lock(&c.pool).held(&tx.id()).is_some());
    assert!(sent.elapsed() < Duration::from_secs(15), "passed on in {:?}", sent.elapsed());
    drop(held);
}

#[test]
fn a_packet_with_no_wait_waits_for_its_next_relay_to_be_linked() {
    let blocks = mine(2);
    let ((a, _), (b, b_at), (c, _)) =
        (node("unlinked-a", &blocks), node("unlinked-b", &blocks), node("unlinked-c", &blocks));
    let tx = payment(&a);
    let stem = Message::Stem(Box::new(Tx::decode(&tx.encode()).unwrap()), mempool::stamp(&tx)).encode();
    let packet = route::wrap(&[b.hop(), c.hop()], &[], &stem, route::Kind::Packet, || [5; 32]).unwrap().0;
    // The second relay is not linked to the first yet when the packet comes.
    let mut stream = TcpStream::connect(b_at).unwrap();
    let (mut seal, _open) = link::connect(&mut stream, [7; 64]).unwrap();
    let wallet = stream.local_addr().unwrap();
    until(|| b.link(wallet).is_some());
    seal.send(&mut stream, &Message::Packet(packet).encode()).unwrap();
    // Taken in a moment: before this fix it was dropped then, and the second relay never had it.
    thread::sleep(Duration::from_secs(1));
    joined(&c, b_at, &c, 2);
    until(|| lock(&c.pool).held(&tx.id()).is_some());
}

#[test]
fn a_node_pads_from_its_first_message() {
    let (_a, at) = node("first-padded", &[]);
    let (mut stream, ..) = linked(at);
    // The length in front of the first message, its `Am`, carries the mark of a padded one.
    let mut len = [0; 4];
    io::Read::read_exact(&mut stream, &mut len).unwrap();
    assert_ne!(u32::from_le_bytes(len) & 1 << 31, 0);
}

#[test]
fn a_peer_that_stops_reading_holds_up_no_one_and_its_link_ends() {
    let (a, a_at) = node("stuck", &[]);
    let joined = || {
        let mut stream = TcpStream::connect(a_at).unwrap();
        let link = link::connect(&mut stream, *random::<64>().unwrap()).unwrap();
        let at = stream.local_addr().unwrap();
        until(|| a.link(at).is_some());
        (stream, link, at)
    };
    let (stream, (mut seal, _open), stuck) = joined();
    // It says something now and then, so it is not dropped for silence, and reads nothing.
    let mut talking = stream.try_clone().unwrap();
    thread::spawn(move || {
        while seal.send(&mut talking, &Message::Quiet.encode()).is_ok() {
            thread::sleep(Duration::from_millis(500));
        }
    });
    let (mut other, (mut other_seal, mut other_open), other_at) = joined();
    let (began, mut slowest, big) = (Instant::now(), Duration::ZERO, vec![0; 65_536]);
    // The other peer speaks now and then too, so neither link ends for silence however slow the machine.
    let mut said = Instant::now();
    let mut put = |slowest: &mut Duration, seal: &mut Seal, stream: &mut TcpStream| {
        let put = Instant::now();
        a.send(|to| *to == stuck, &big);
        *slowest = (*slowest).max(put.elapsed());
        if said.elapsed() > SILENT / 5 {
            seal.send(stream, &Message::Quiet.encode()).unwrap();
            said = Instant::now();
        }
    };
    for _ in 0..200 {
        put(&mut slowest, &mut other_seal, &mut other);
    }
    // The other peer's question is answered while the stuck one's line is full.
    other_seal.send(&mut other, &Message::GetRoutes.encode()).unwrap();
    while !matches!(Message::decode(&other_open.receive(&mut other).unwrap()), Some(Message::Paths(_))) {}
    assert!(began.elapsed() < Duration::from_secs(15), "answered after {:?}", began.elapsed());
    while a.link(stuck).is_some() {
        assert!(began.elapsed() < 3 * WRITE, "the stuck link stands after {:?}", began.elapsed());
        put(&mut slowest, &mut other_seal, &mut other);
    }
    assert!(slowest < Duration::from_millis(100), "a handler waited {slowest:?}");
    other_seal.send(&mut other, &Message::Quiet.encode()).unwrap();
    assert!(a.link(other_at).is_some(), "the other link stays");
}

#[test]
fn a_peer_that_reads_a_byte_now_and_then_has_its_link_ended() {
    let (a, a_at) = node("trickle", &[]);
    let mut stream = TcpStream::connect(a_at).unwrap();
    let (mut seal, _open) = link::connect(&mut stream, *random::<64>().unwrap()).unwrap();
    let at = stream.local_addr().unwrap();
    until(|| a.link(at).is_some());
    // It takes in a byte each tenth of a second, under every socket's timeout, and says something now and then.
    let (mut talking, mut reading) = (stream.try_clone().unwrap(), stream.try_clone().unwrap());
    thread::spawn(move || {
        while seal.send(&mut talking, &Message::Quiet.encode()).is_ok() {
            thread::sleep(Duration::from_millis(500));
        }
    });
    thread::spawn(move || {
        while io::Read::read(&mut reading, &mut [0]).is_ok_and(|read| read == 1) {
            thread::sleep(Duration::from_millis(100));
        }
    });
    let (began, big) = (Instant::now(), vec![0; 65_536]);
    while a.link(at).is_some() {
        assert!(began.elapsed() < 6 * WRITE, "the slow link stands after {:?}", began.elapsed());
        a.send(|to| *to == at, &big);
        thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn a_full_line_drops_whole_messages_and_takes_a_large_one_when_empty() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let at = listener.local_addr().unwrap();
    let far = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let _ = link::accept(&mut stream, [8; 32]).unwrap();
        stream
    });
    let mut stream = TcpStream::connect(at).unwrap();
    let (seal, _open) = link::connect(&mut stream, [7; 64]).unwrap();
    let _far = far.join().unwrap();
    let dropped = Arc::default();
    let line = Line::new(seal, stream, Arc::clone(&dropped));
    line.put(&vec![1; 2 * AHEAD]);
    line.put(&Message::Packet(vec![1; 15]).encode());
    line.put(&Message::Ask(1, vec![1; 7]).encode());
    assert_eq!(lock(&line.waiting).messages.len(), 1, "a message past the limit goes on an empty line, alone");
    lock(&line.waiting).messages.clear();
    lock(&line.waiting).bytes = 0;
    for _ in 0..AHEAD_MESSAGES + 10 {
        line.put(&[1; 16]);
    }
    let waiting = lock(&line.waiting);
    assert_eq!(waiting.messages.len(), AHEAD_MESSAGES);
    assert!(waiting.messages.iter().all(|message| message.len() == 16), "kept whole");
    drop(waiting);
    line.end();
    line.put(&[1; 16]);
    assert!(lock(&line.waiting).messages.is_empty(), "nothing is queued on an ended line");
    let counted = [("other", (10, 160)), ("packet", (1, 16)), ("question", (1, 16))];
    assert_eq!(
        *lock(&dropped),
        counted.into(),
        "what a full line dropped is counted, and what an ended one did is not"
    );
}

#[test]
fn a_transaction_reaches_a_peer_which_mines_it_with_its_fee() {
    let blocks = mine(FUNDED);
    let ((a, a_at), (b, _)) = (node("pays", &blocks), node("mines", &blocks));
    joined(&b, a_at, &b, FUNDED);
    until(|| !lock(&a.peers).is_empty());
    let tx = payment(&a);
    let nonce = mempool::stamp(&tx);
    assert_eq!(a.submit(Tx::decode(&tx.encode()).unwrap(), nonce.wrapping_add(1)), Err(Stamp));
    assert_eq!(a.submit(tx, nonce), Ok(()));
    let waiting = |node: &Test| lock(&node.pool).waiting();
    until(|| waiting(&b) == 1);
    // Handed it on its first leg, or told of it and asking once: as the node's part this epoch has it.
    assert!(lock(&a.asked).is_empty() && lock(&b.asked).len() <= 1);
    assert!(b.mine(&Miner::Shielded(Box::new(MINER.clone())), 1, &b.work).unwrap());
    until(|| a.height() == FUNDED + 1);
    let forks = lock(&a.forks);
    let block = forks.block(&forks.state().tip()).unwrap();
    assert_eq!((block.txs.len(), block.coinbase.rewards[0].value), (1, money::reward(FUNDED) + tx::STEP));
    assert_eq!((waiting(&a), waiting(&b)), (0, 0), "and it waits no more");
}

#[test]
fn a_miner_merges_nothing_while_merging_is_off_and_mines_the_payments_with_their_proofs() {
    let blocks = mine(FUNDED);
    let ((a, a_at), (b, _)) = (node("merged", &blocks), node("merges", &blocks));
    joined(&b, a_at, &b, FUNDED);
    let pays = |with: u8| {
        let outputs = coinbase::pay(0, &[(MINER.clone(), 1), (MINER.clone(), 2)], [with; 32]).rewards;
        Tx {
            version: tx::VERSION,
            anchor: lock(&b.forks).state().tree().root(),
            not_before: 0,
            reveal: [0; 32],
            pool: 0,
            moves: vec![],
            nullifiers: vec![[with; 64], [with + 100; 64]],
            outputs: outputs.into_iter().map(|reward| reward.output).collect(),
            t_inputs: vec![],
            t_outputs: vec![],
            fee: tx::STEP,
            proof: vec![with],
            bond: None,
            carried: vec![],
            calls: vec![],
        }
    };
    for with in 1..=3 {
        let tx = pays(with);
        let nonce = mempool::stamp(&tx);
        b.submit(tx, nonce).unwrap();
    }
    until(|| lock(&b.stem).is_empty());
    let never = |_: &[Paid<'_>]| unreachable!("merging is off");
    assert_eq!((b.merge(never), b.merge_old(never).unwrap()), (0, None));
    assert!(b.mine(&Miner::Shielded(Box::new(MINER.clone())), 1, &b.work).unwrap());
    until(|| a.height() == FUNDED + 1);
    for node in [&a, &b] {
        let forks = lock(&node.forks);
        let block = forks.block(&forks.state().tip()).unwrap();
        let mut proofs: Vec<&[u8]> = block.txs.iter().map(|tx| &tx.proof[..]).collect();
        proofs.sort_unstable();
        assert_eq!((proofs, block.merge.len()), (vec![&[1][..], &[2], &[3]], 0), "each with its own proof");
    }
}

/// The whole way with the real proof: a wallet follows one node's chain, pays, the proof is checked by both
/// nodes, the second mines it, and the wallet paid finds its note through the second node.
#[test]
fn a_wallet_pays_another_through_two_nodes() {
    use wallet::{Ledger, Payment, Viewer};
    let blocks = mine(money::MATURITY + 2);
    let ((a, a_at), (b, b_at)) =
        (checking("wallet-a", &blocks, proof::proves), checking("wallet-b", &blocks, proof::proves));
    joined(&b, a_at, &b, a.height());
    until(|| !lock(&a.peers).is_empty());
    let link = reader;
    let held = |ledger: &Ledger| ledger.notes.iter().map(|(coin, _)| coin.note.value).sum::<u64>();

    // A new link each time: proving is longer than a test's node waits for a silent peer.
    let mut ledger = Ledger::new(Viewer::new(&[9; 32], 1));
    link(a_at).follow(&mut ledger, now, |_, _| [0; 32]).unwrap();
    assert_eq!((ledger.end.height, held(&ledger)), (a.height(), money::reward(1)));
    let (coins, fee) = wallet::choose(&ledger.notes, 1, 7, 0, 1).unwrap();
    let pay = Payment {
        coins: &coins,
        public: &[],
        to: &[(keys::address(&[6; 32], 0), 7, [0; 512])],
        t_to: vec![],
        fee,
        swap: None,
        save: None,
        bond: None,
    };
    let (tx, witness) = wallet::spend(&[9; 32], pay, ledger.anchor(), ledger.end.height, [2; 32]).unwrap();
    let tx = wallet::prove(tx, 0, &witness);
    // Stamped before the link is made: a stamp can take longer than a test's node waits for a silent peer.
    let nonce = mempool::stamp(&tx);
    // No relay is registered here, so the payment goes to the node as it is, as `wallet --direct` sends it.
    let mut payer = link(a_at);
    payer.direct = true;
    payer.stamped(tx, nonce, [8; 32]).unwrap();
    until(|| lock(&b.pool).waiting() == 1 && lock(&b.stem).is_empty());
    assert!(b.mine(&Miner::Shielded(Box::new(MINER.clone())), 1, &b.work).unwrap());

    let (mut theirs, mut paid) = (link(b_at), Ledger::new(Viewer::new(&[6; 32], 1)));
    theirs.follow(&mut paid, now, |_, _| [0; 32]).unwrap();
    assert_eq!(held(&paid), 7);
    until(|| a.height() == b.height());
    link(a_at).follow(&mut ledger, now, |_, _| [0; 32]).unwrap();
    assert_eq!(held(&ledger), money::reward(1) + money::reward(2) - 7 - fee, "from where it had got to");
}

/// A real payment, for [`costly`].
static REAL: std::sync::OnceLock<Tx> = std::sync::OnceLock::new();

/// Says yes to any proof after doing the work of checking a real one.
fn costly(_: Proved<'_>) -> bool {
    proof::proves(Proved::Tx(REAL.get().expect("a payment"), 0))
}

/// A full block's way between nodes, timed: `FULL` payments (98 unless set, a block's most), each with a proof of a
/// real one's size that costs a real check. First as it should go: the payments relayed, then the block mined and
/// taken by a node that holds them. Then the worst: a node that saw none of them takes the block.
#[test]
#[ignore = "minutes of work and gigabytes"]
fn a_full_block_passes_between_nodes() {
    use wallet::{Ledger, Payment, Viewer};
    let count: u16 = std::env::var("FULL").map_or(98, |count| count.parse().expect("a count"));
    let blocks = mine(money::MATURITY + 2);
    let ((a, a_at), (b, b_at), (c, _)) =
        (checking("full-a", &blocks, costly), checking("full-b", &blocks, costly), checking("full-c", &blocks, costly));
    joined(&b, a_at, &b, a.height());
    until(|| !lock(&a.peers).is_empty());
    let mut ledger = Ledger::new(Viewer::new(&[9; 32], 1));
    let link = reader(a_at);
    { link }.follow(&mut ledger, now, |_, _| [0; 32]).unwrap();
    let (coins, fee) = wallet::choose(&ledger.notes, 1, 7, 0, 1).unwrap();
    let to = [(keys::address(&[6; 32], 0), 7, [0; 512])];
    let pay = Payment { coins: &coins, public: &[], to: &to, t_to: vec![], fee, swap: None, save: None, bond: None };
    let (tx, witness) = wallet::spend(&[9; 32], pay, ledger.anchor(), ledger.end.height, [2; 32]).unwrap();
    let real = REAL.get_or_init(|| wallet::prove(tx, 0, &witness));

    // The payments: the real one's bytes, each with nullifiers and a proof of its own.
    let paid = |at: u16| {
        let mut tx = Tx::decode(&real.encode()).unwrap();
        for (which, nf) in (1u8..).zip(&mut tx.nullifiers) {
            nf[..2].copy_from_slice(&at.to_le_bytes());
            nf[2] = which;
        }
        let end = tx.proof.len() - 2;
        tx.proof[end..].copy_from_slice(&at.to_le_bytes());
        tx
    };
    let time = Instant::now();
    let stamped: Vec<(Tx, u64)> = thread::scope(|scope| {
        let made: Vec<_> = (0..16u16)
            .map(|part| {
                scope.spawn(move || {
                    (part..count).step_by(16).map(|at| (paid(at), mempool::stamp(&paid(at)))).collect::<Vec<_>>()
                })
            })
            .collect();
        made.into_iter().flat_map(|made| made.join().unwrap()).collect()
    });
    let bytes: usize = stamped.iter().map(|(tx, _)| tx.encode().len()).sum();
    eprintln!("FULL {count} payments, {bytes} bytes, stamped in {:?}", time.elapsed());

    let waiting = |node: &Test| lock(&node.pool).waiting();
    let wait = |what: &str, done: &dyn Fn() -> bool| {
        let time = Instant::now();
        while !done() {
            assert!(time.elapsed() < Duration::from_mins(20), "{what}");
            thread::sleep(Duration::from_millis(5));
        }
    };
    let time = Instant::now();
    for (tx, nonce) in stamped {
        a.submit(tx, nonce).unwrap();
    }
    eprintln!("FULL taken by the first node in {:?}", time.elapsed());
    wait("relayed", &|| waiting(&b) == usize::from(count));
    eprintln!("FULL all waiting at the second node {:?} after the first was given the first", time.elapsed());

    let (height, time) = (b.height(), Instant::now());
    assert!(b.mine(&Miner::Shielded(Box::new(MINER.clone())), 1, &b.work).unwrap());
    let mined = time.elapsed();
    wait("the block", &|| a.height() == height + 1);
    eprintln!(
        "FULL block made in {mined:?}; at a node that held its payments {:?} after it was made",
        time.elapsed().saturating_sub(mined)
    );

    let (from, time) = (c.clone(), Instant::now());
    thread::spawn(move || from.connect(&b_at.to_string()));
    wait("the block, unseen", &|| c.height() == height + 1);
    eprintln!("FULL block at a node that had seen none of its payments in {:?}", time.elapsed());
    let forks = lock(&c.forks);
    assert_eq!(forks.block(&forks.state().tip()).unwrap().txs.len(), usize::from(count));
}

#[test]
fn peers_that_come_cannot_take_every_place_and_the_next_joined_is_far_from_the_rest() {
    let at = |a: u8, b: u8, c: u8| SocketAddr::from(([a, b, c, 1], 1));
    // Four nodes from one part of the network leave places for its wallets, up to as many again; a fifth node
    // is refused once it shows itself one (`Node::shown`).
    let peers = [at(9, 9, 1), at(9, 9, 2), at(9, 9, 4), at(9, 9, 5)];
    assert!(room(at(9, 9, 3), false, &peers, &[]), "a home whose nodes fill its part opens its wallets");
    let home = [&peers[..], &[at(9, 9, 6), at(9, 9, 7), at(9, 9, 8)]].concat();
    assert!(room(at(9, 9, 3), false, &home, &[]) && room(at(9, 8, 3), false, &home, &[]));
    let eight = [&home[..], &[at(9, 9, 3)]].concat();
    assert!(!room(at(9, 9, 9), false, &eight, &[]), "but not more than twice as many links in all");
    assert!(room(at(9, 8, 3), false, &eight, &[]), "one from elsewhere has a place");
    assert!(room(at(9, 9, 9), true, &eight, &[]), "a peer the node chose is not counted so");
    assert!(room(at(9, 9, 9), false, &eight, &eight[..1]), "nor is one it chose counted among those that came");
    assert!(room(at(127, 0, 0), false, &[at(127, 0, 1), at(127, 0, 2)], &[]));
    // Those that came fill all but the places kept for the node's own choices, which stay open to those.
    let came: Vec<SocketAddr> = (0..PEERS - WANT).map(|i| at(10, u8::try_from(i).unwrap(), 0)).collect();
    assert!(!room(at(11, 0, 0), false, &came, &[]) && room(at(11, 0, 0), true, &came, &[]));
    assert!(room(at(11, 0, 0), false, &came[1..], &[]));
    let all: Vec<SocketAddr> = (0..PEERS).map(|i| at(10, u8::try_from(i).unwrap(), 0)).collect();
    assert!(!room(at(11, 0, 0), true, &all, &all));
    // The next joined is drawn by lot from the places in a part no peer is in, or from all if there is none.
    let free = [at(9, 9, 7), at(5, 5, 5), at(6, 6, 6)];
    assert!((0..9).all(|lot| pick(&free, &peers, lot) != Some(free[0])));
    assert_eq!((pick(&free, &peers, 0), pick(&free, &peers, 1)), (Some(free[1]), Some(free[2])));
    assert_eq!((pick(&free[..1], &peers, 5), pick(&[], &peers, 5)), (Some(free[0]), None));
}

#[test]
fn a_silent_peer_is_dropped_and_a_node_is_not_silent() {
    let ((a, a_at), (b, _)) = (node("silent-a", &[]), node("silent-b", &[]));
    joined(&b, a_at, &b, 1);
    let mut stream = TcpStream::connect(a_at).unwrap();
    let _link = link::connect(&mut stream, [7; 64]).unwrap();
    until(|| lock(&a.peers).len() == 2);
    thread::sleep(2 * SILENT);
    assert_eq!((lock(&a.peers).len(), lock(&b.peers).len()), (1, 1), "the node that says it is there stays");
}

#[test]
fn a_padded_link_that_goes_quiet_is_dropped_before_one_that_is_not_padded() {
    let (a, a_at) = node("hushed", &[]);
    let joined = |randomness| {
        let mut stream = TcpStream::connect(a_at).unwrap();
        let link = link::connect(&mut stream, randomness).unwrap();
        let at = stream.local_addr().unwrap();
        until(|| a.link(at).is_some());
        (stream, link, at)
    };
    let (mut stream, (mut seal, _open), padded) = joined([7; 64]);
    say(&keys::Identity::new([7; 32]), &mut seal, &mut stream).unwrap();
    until(|| a.link(padded).is_some_and(|link| lock(&link.seal).padded()));
    // A node goes on to its questions: the shorter limit holds from what it says next.
    let (_other, _link, plain) = joined([8; 64]);
    // It speaks last, by half of what lies between the two limits, so it goes first by the shorter one alone. Both
    // gone at once is no failure: a machine that stalls past both limits says nothing of either.
    thread::sleep(SILENT.saturating_sub(HUSHED) / 2);
    seal.send(&mut stream, &Message::Quiet.encode()).unwrap();
    let gone = |at| a.link(at).is_none();
    until(|| gone(padded) || gone(plain));
    assert!(gone(padded), "the one that is not padded may be quiet for longer");
    until(|| gone(plain));
}

#[test]
fn nodes_that_join_one_node_find_each_other_and_a_node_knows_itself() {
    let ((a, a_at), (b, _), (c, _)) = (node("find-a", &[]), node("find-b", &[]), node("find-c", &[]));
    joined(&b, a_at, &b, 1);
    joined(&c, a_at, &c, 1);
    until(|| [&a, &b, &c].iter().all(|node| lock(&node.peers).len() == 2));
    a.connect(&a_at.to_string());
    until(|| lock(&a.book).own == [a_at] && lock(&a.peers).len() == 2);
    let kept = std::fs::read_to_string(&lock(&b.book).file).unwrap();
    assert!(kept.lines().any(|line| line.parse() == Ok(a_at)), "what a node knows is on disk");
    assert!(!lock(&a.book).known.contains(&a_at));
}

#[test]
fn a_place_is_linked_once_and_a_link_only_tried_refuses_no_peer() {
    let ((a, a_at), (b, b_at)) = (node("once-a", &[]), node("once-b", &[]));
    // The node with the larger number comes; the other is trying its place, which takes no connection
    // from there, as a home computer's does not.
    let (comes, takes, takes_at) = if a.id > b.id { (a, b, b_at) } else { (b, a, a_at) };
    comes.port.store(1, Relaxed);
    let tried = SocketAddr::new(takes_at.ip(), 1);
    lock(&takes.book).linked.push((tried, tried, None));
    let joining = comes.clone();
    thread::spawn(move || joining.connect(&takes_at.to_string()));
    until(|| lock(&takes.book).linked.len() == 2);
    assert_eq!(lock(&takes.peers).len(), 1, "the peer that came stays");
    // A second link to the same place is not made.
    assert_eq!(comes.connect(&takes_at.to_string()).kind(), ErrorKind::AlreadyExists);
    assert_eq!(lock(&comes.peers).len(), 1);
}

#[test]
fn two_nodes_that_dial_each_other_at_once_keep_the_smaller_ones_link() {
    let proof_ok: ProofOk = |_| true;
    for smaller_first in [true, false] {
        let name = |end: &str| format!("single-{smaller_first}-{end}");
        let (small, small_at) = made(&name("small"), &[], proof_ok, |node| Node { id: 1, ..node });
        let (large, large_at) = made(&name("large"), &[], proof_ok, |node| Node { id: 2, ..node });
        until(|| [&small, &large].iter().all(|node| node.port.load(Relaxed) != 0));
        let (one, other) = ((small.clone(), small_at), (large.clone(), large_at));
        let ((first, first_at), (last, last_at)) = if smaller_first { (one, other) } else { (other, one) };
        let number = first.id;
        thread::spawn(move || first.connect(&last_at.to_string()));
        // The last hears the first's place before its own link, dialed meanwhile, has a place among its peers.
        until(|| lock(&last.book).linked.iter().any(|(.., id)| *id == Some(number)));
        let dialed = thread::spawn(move || {
            let (stream, at) = last.dial(&first_at.to_string()).unwrap();
            last.talk(stream, at, true)
        });
        let places = |node: &Test| lock(&node.peers).iter().map(|(at, ..)| *at).collect::<Vec<_>>();
        until(|| {
            let came = places(&large);
            let done = dialed.is_finished() || !smaller_first;
            done && places(&small) == [large_at] && came.len() == 1 && came[0] != small_at
        });
    }
}

#[test]
fn a_link_dialed_beside_one_that_stands_and_refused_is_never_taken() {
    let dir = std::env::temp_dir().join(format!("coin-node-{}-stands-c", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let (work, proof_ok): (Work, ProofOk) = (|_, _| [0; 32], |_| true);
    let mut c: Test = Node::open(&dir, false, work, proof_ok).unwrap();
    c.id = 1;
    let (b, b_at) = made("stands-b", &[], proof_ok, |b| Node { id: 2, ..b });
    // c joins before it listens, so it never says where: b does not know c is linked at its place.
    let c = Arc::new(c);
    let joining = c.clone();
    thread::spawn(move || joining.connect(&b_at.to_string()));
    until(|| lock(&c.book).dialed.len() == 1 && lock(&b.who).len() == 1);
    let (first, name) = lock(&b.who)[0];
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let (c_at, listening) = (listener.local_addr().unwrap(), c.clone());
    thread::spawn(move || listening.listen(&listener));
    b.learn(&[c_at], c_at);
    // b dials it every `DIAL`, and c, the smaller number, refuses each such link once b has said its place.
    let (mut beside, mut times, start) = (false, 0, Instant::now());
    while times < 3 || beside {
        let two = lock(&b.who).iter().filter(|(_, of)| *of == name).count() == 2;
        times += u32::from(two && !beside);
        beside = two;
        assert_eq!(b.next(&name), Some(first), "the link that stands, not the one refused");
        assert!(start.elapsed() < Duration::from_secs(60), "{times} links made beside it");
        thread::sleep(Duration::from_micros(200));
    }
}

#[test]
fn two_nodes_behind_one_address_are_two_peers() {
    let mut nodes = [node("nat-a", &[]), node("nat-b", &[]), node("nat-c", &[])];
    nodes.sort_by_key(|(node, _)| node.id);
    let [(server, server_at), (first, _), (second, _)] = nodes;
    // Both name the same place, as two computers behind one router that listen on the same port do.
    for node in [&first, &second] {
        until(|| node.port.load(Relaxed) != 0);
        node.port.store(1, Relaxed);
    }
    for node in [&first, &second] {
        let joining = node.clone();
        thread::spawn(move || joining.connect(&server_at.to_string()));
        until(|| lock(&node.peers).len() == 1);
    }
    until(|| lock(&server.book).linked.iter().filter(|(.., who)| who.is_some()).count() == 2);
    assert_eq!(lock(&server.peers).len(), 2, "the larger numbers both stay linked");
}

#[test]
fn a_node_named_with_its_place_must_be_that_node() {
    let ((a, _), (b, b_at), (c, _)) = (node("pin-a", &[]), node("pin-b", &[]), node("pin-c", &[]));
    assert_ne!(b.name(), c.name());
    // Another node's name: the link ends before anything is said by it.
    let wrong = a.connect(&format!("{b_at}={}", c.name()));
    assert!(wrong.kind() == ErrorKind::PermissionDenied && lock(&a.peers).is_empty());
    assert_eq!(a.connect(&format!("{b_at}=zz")).kind(), ErrorKind::InvalidInput, "not a name");
    let (joining, to) = (a.clone(), format!("{b_at}={}", b.name()));
    thread::spawn(move || joining.connect(&to));
    until(|| lock(&a.peers).len() == 1 && lock(&b.peers).len() == 1);
    // The name is the same when the node starts again: it comes from the seed in its directory.
    let dir = std::env::temp_dir().join(format!("coin-node-{}-pin-b", std::process::id()));
    let (work, proof_ok): (Work, ProofOk) = (|_, _| [0; 32], |_| true);
    let again: Test = Node::open(&dir, false, work, proof_ok).unwrap();
    assert_eq!(again.name(), b.name());
}

#[test]
fn two_ends_that_meet_learn_who_the_other_is() {
    let (one, other) = (keys::Identity::new([1; 32]), keys::Identity::new([2; 32]));
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let at = listener.local_addr().unwrap();
    let came = thread::spawn(move || met(&mut listener.accept().unwrap().0, &other, false).unwrap().2);
    let (seal, _open, name) = met(&mut TcpStream::connect(at).unwrap(), &one, true).unwrap();
    assert_eq!(name, hex(&keys::node_name(keys::Identity::new([2; 32]).key())));
    assert_eq!(came.join().unwrap(), hex(&keys::node_name(one.key())));
    // What an end says on one link shows nothing on another.
    let said = Message::Am(Box::new(*one.key()), Box::new(one.sign(&[7; 64], [0; 32])), 1).encode();
    assert!(shown(&said, &seal).is_none());
}

#[test]
fn a_monero_block_that_commits_to_a_job_brings_its_block_into_the_chain() {
    let (node, _) = node("merged-alone", &mine(2));
    let to = wallet::text(&MINER);
    let (commitment, header) = node.job(&to).unwrap().unwrap();
    assert_eq!((header.height, header.prev), (2, node.forks.lock().unwrap().state().tip()));
    assert_eq!(node.job(&to).unwrap().unwrap().0, commitment, "the same job while the chain stays");
    assert!(node.job("no address").is_err());
    // A Monero block of one transaction, its coinbase, whose tag holds the commitment alone.
    let monero = |root: [u8; 32]| {
        let mut blob = [&[16, 0, 1][..], &[8; 32], &[0; 4]].concat();
        blob.extend([2, 60, 1, 0xff, 5, 1, 1, 2]);
        blob.extend([7; 32]);
        blob.extend([35, 3, 33, 0]);
        blob.extend(root);
        blob.extend([0, 0]); // no RingCT, no other transactions
        blob
    };
    assert!(!node.solved(&commitment, &monero([1; 32]), [6; 32], vec![]).unwrap(), "another commitment");
    assert!(node.solved(&commitment, &monero(commitment), [6; 32], vec![]).unwrap());
    let forks = node.forks.lock().unwrap();
    let tip = forks.full(&forks.state().tip()).unwrap();
    assert!(tip.height == 2 && !tip.aux.is_empty());
    drop(forks);
    assert!(!node.solved(&commitment, &monero(commitment), [6; 32], vec![]).unwrap(), "a job is taken once");
}

#[test]
fn p2pool_is_answered_as_its_merge_mining_calls_ask() {
    use std::io::{Read, Write};
    let (node, _) = node("p2pool", &mine(1));
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let at = listener.local_addr().unwrap();
    let served = Arc::clone(&node);
    let own = wallet::text(&MINER);
    thread::spawn(move || p2pool::serve(&*served, &listener, Some(&own)));
    let call = |body: String| {
        let mut stream = TcpStream::connect(at).unwrap();
        let head = format!("POST /json_rpc HTTP/1.1\r\nHost: x\r\nContent-Length: {}\r\n\r\n", body.len());
        stream.write_all(format!("{head}{body}").as_bytes()).unwrap();
        let mut reply = String::new();
        stream.read_to_string(&mut reply).unwrap();
        reply.split_once("\r\n\r\n").unwrap().1.to_string()
    };
    let id = call(r#"{"jsonrpc":"2.0","id":"0","method":"merge_mining_get_chain_id"}"#.into());
    let chain = hex(&chain::monero::chain_id());
    assert_eq!(
        id,
        format!(
            r#"{{"jsonrpc":"2.0","id":"0","result":{{"chain_id":"{chain}","ticker":"NLZ","denomination":100000000}}}}"#
        )
    );
    let to = wallet::text(&MINER);
    let ask =
        format!(r#"{{"id":1,"method":"merge_mining_get_aux_block","params":{{"address":"{to}","aux_hash":""}}}}"#);
    let job = call(ask);
    let hash = hex(&node.job(&to).unwrap().unwrap().0);
    assert!(job.contains(&format!(r#""aux_hash":"{hash}""#)) && job.contains(r#""aux_height":1}"#), "{job}");
    let again = format!(
        r#"{{"id":2,"method":"merge_mining_get_aux_block","params":{{"address":"{to}","aux_hash":"{hash}"}}}}"#
    );
    assert_eq!(call(again), r#"{"jsonrpc":"2.0","id":2,"result":{}}"#, "nothing new");
    let submit = |blob: &str| {
        let params = format!(
            r#"{{"aux_blob":"{hash}","aux_hash":"{hash}","blob":"{blob}","merkle_proof":[],"path":0,"seed_hash":"{}"}}"#,
            hex(&[6; 32])
        );
        call(format!(r#"{{"id":3,"method":"merge_mining_submit_solution","params":{params}}}"#))
    };
    assert!(submit("zz").contains(r#""error":"no blob""#), "an error is a plain string");
    // An empty address, as P2Pool sends one that does not fit its buffer: the node's own. A transparent one as
    // given, and one that is no address refused.
    let aux = |to: &str| {
        let ask = format!(r#"{{"id":4,"method":"merge_mining_get_aux_block","params":{{"address":"{to}"}}}}"#);
        call(ask)
    };
    assert!(aux("").contains(&format!(r#""aux_hash":"{hash}""#)), "the job for the node's own address");
    let t_to = wallet::t_text(&keys::t_address(&keys::transparent(&[4; 32], 0)));
    let open = hex(&node.job(&t_to).unwrap().unwrap().0);
    assert!(open != hash && aux(&t_to).contains(&format!(r#""aux_hash":"{open}""#)), "a transparent address");
    assert!(aux("nothing").contains(r#""error":"no block for that address"#));
    let commitment: Vec<u8> = (0..32).map(|i| u8::from_str_radix(&hash[2 * i..2 * i + 2], 16).unwrap()).collect();
    let mut blob =
        [&[16, 0, 1][..], &[8; 32], &[0; 4], &[2, 60, 1, 0xff, 5, 1, 1, 2], &[7; 32], &[35, 3, 33, 0]].concat();
    blob.extend(commitment);
    blob.extend([0, 0]);
    assert!(submit(&hex(&blob)).contains(r#""result":{"status":"accepted"}"#));
    assert_eq!(node.height(), 2);
}

#[test]
fn an_unlisted_node_that_dials_out_is_not_learned_and_passes_on_no_place() {
    let (listed, at) = node("lister", &mine(1));
    let (home, _) = node("home", &mine(1));
    home.unlisted.store(true, Relaxed);
    home.port.store(at.port() + 1, Relaxed); // it listens, and still says nothing of where
    // Nor of another unlisted machine it knows: each of one owner's machines knew the others' homes.
    lock(&home.book).known.push("127.0.0.9:18445".parse().unwrap());
    let dialer = Arc::clone(&home);
    thread::spawn(move || dialer.connect(&at.to_string()));
    until(|| !lock(&listed.peers).is_empty());
    thread::sleep(Duration::from_millis(500));
    assert!(lock(&listed.book).known.is_empty(), "no place learned");
}

#[test]
fn a_relay_that_dials_itself_keeps_its_own_notice() {
    let (node, at) = node("itself", &mine(1));
    let (key, route) = (Box::new(*node.identity.key()), node.hop().1);
    let signature = Box::new([0; peer::AM_SIGNATURE]);
    lock(&node.notices).push(Notice { key, bond: [0; 64], place: at, route, time: now(), signature });
    // The link to itself shows its own name and is dropped; its notice stays.
    let _ = node.connect(&format!("{at}={}", hex(&keys::node_name(node.identity.key()))));
    until(|| lock(&node.peers).is_empty());
    thread::sleep(Duration::from_millis(300));
    assert_eq!(lock(&node.notices).len(), 1);
}

#[test]
fn a_node_behind_the_chain_asks_for_the_relays_again_once_it_is_not() {
    let blocks = mine(3);
    let ((a, a_at), (b, b_at)) = (node("late-a", &blocks[..1]), node("late-b", &blocks));
    let (key, route) = (Box::new(*b.identity.key()), b.hop().1);
    let signature = Box::new([0; peer::AM_SIGNATURE]);
    let notice = Notice { key, bond: [9; 64], place: b_at, route, time: now(), signature };
    assert!(!a.noticed(notice.clone(), None) && a.unknown.load(Relaxed), "its bond is in a block not held yet");
    joined(&b, a_at, &a, 3);
    assert!(a.unknown.load(Relaxed), "its last block is an old one still");
    assert!(b.mine(&Miner::Shielded(Box::new(MINER.clone())), 1, &b.work).unwrap());
    until(|| a.height() == 4 && !a.unknown.load(Relaxed));
    assert!(!a.noticed(notice, None) && !a.unknown.load(Relaxed), "nothing anyone makes up has it ask again");
}

#[test]
fn a_notice_naming_another_relays_key_for_packets_is_refused() {
    let (a, b) = (node("first", &[]).0, node("copier", &[]).0);
    let notice = |node: &Test, route| Notice {
        key: Box::new(*node.identity.key()),
        bond: [0; 64],
        place: "127.0.0.1:1".parse().unwrap(),
        route,
        time: now(),
        signature: Box::new([0; peer::AM_SIGNATURE]),
    };
    let held = [notice(&a, a.hop().1)];
    assert!(claimed(held.iter(), &notice(&b, a.hop().1)), "the other's key");
    assert!(!claimed(held.iter(), &notice(&a, a.hop().1)), "its own again");
    assert!(!claimed(held.iter(), &notice(&b, b.hop().1)), "a key of its own");
}

/// An encrypted link to the node at `at`, as a client or a node that came opens one.
fn linked(at: SocketAddr) -> (TcpStream, Seal, Open) {
    let mut stream = TcpStream::connect(at).unwrap();
    stream.set_read_timeout(Some(Duration::from_secs(60))).unwrap();
    let (seal, open) = link::connect(&mut stream, [7; 64]).unwrap();
    (stream, seal, open)
}

/// Says on a link that this end is there, as a node does, until the link ends: the node drops one it hears nothing on
/// for `HUSHED`, which a test on a busy computer may take longer than.
fn stays(mut stream: TcpStream, mut seal: Seal) {
    thread::spawn(move || {
        while seal.send(&mut stream, &Message::Quiet.encode()).is_ok() {
            thread::sleep(QUIET / 4);
        }
    });
}

/// A relay and where it listens, every place it keeps for peers that came taken, if `crowded`.
fn serving(name: &str, crowded: bool) -> (Arc<Test>, SocketAddr) {
    let place = "127.0.0.1:1".parse().unwrap();
    let (relay, at) = made(name, &[], |_| true, |node| node.relaying(Some(place)));
    let came = if crowded { PEERS - WANT } else { 0 };
    // One after another: more than `MEETING_EACH` handshakes at once from one address are refused.
    for _ in 0..came {
        let (stream, seal, _open) = linked(at);
        stays(stream, seal);
    }
    until(|| lock(&relay.peers).len() == came);
    (relay, at)
}

#[test]
fn a_client_has_a_place_when_the_peers_places_are_full_and_a_node_that_came_has_none() {
    let (relay, at) = serving("clients-full", true);
    let (mut stream, mut seal, _open) = linked(at);
    seal.send(&mut stream, &Message::Client.encode()).unwrap();
    until(|| lock(&relay.clients).len() == 1);
    assert_eq!(lock(&relay.peers).len(), PEERS - WANT, "it took no peer's place");
    // One that says anything else first is let go at once.
    let (mut stream, mut seal, mut open) = linked(at);
    seal.send(&mut stream, &Message::Quiet.encode()).unwrap();
    let start = Instant::now();
    while open.receive(&mut stream).is_ok() {}
    assert!(start.elapsed() < SILENT / 2, "it was let go at once and not as silent");
    assert_eq!((lock(&relay.peers).len(), lock(&relay.clients).len()), (PEERS - WANT, 1));
}

#[test]
fn a_peer_is_told_whether_its_own_address_takes_connections_at_a_port() {
    let (_node, at) = serving("reach", false);
    let mut wallet = reader(at);
    let listening = TcpListener::bind("127.0.0.1:0").unwrap();
    let place = listening.local_addr().unwrap();
    assert_eq!(wallet.reach(place.port()).unwrap(), (place, true));
    drop(listening);
    assert_eq!(wallet.reach(place.port()).unwrap(), (place, false), "nothing listens there now");
}

#[test]
fn a_client_is_told_nothing_of_the_chain_and_leaves_the_peers_places() {
    let (relay, at) = serving("clients-told", false);
    let (mut stream, mut seal, mut open) = linked(at);
    seal.send(&mut stream, &Message::Client.encode()).unwrap();
    until(|| lock(&relay.clients).len() == 1 && lock(&relay.peers).is_empty());
    // What every peer is told now, a new block and a place, the client is not.
    relay.send(|_| true, &Message::Tip(mine(1)[0].header.clone()).encode());
    relay.send(|_| true, &Message::At(1, 2).encode());
    seal.send(&mut stream, &Message::GetRelays.encode()).unwrap();
    loop {
        match Message::decode(&open.receive(&mut stream).unwrap()) {
            Some(Message::Relays(_)) => break,
            Some(Message::Tip(_) | Message::At(..) | Message::Block(_)) => panic!("a client was told of the chain"),
            _ => {}
        }
    }
}

#[test]
fn a_wallet_hands_its_payment_to_a_relay_as_a_client_and_it_reaches_the_last_of_three() {
    let blocks = mine(2);
    let place = "127.0.0.1:1".parse().unwrap();
    let (a, a_at) = made("handed-a", &blocks, |_| true, |node| node.relaying(Some(place)));
    let ((b, b_at), (c, _)) = (node("handed-b", &blocks), node("handed-c", &blocks));
    let tx = payment(&a);
    let nonce = mempool::stamp(&tx);
    joined(&b, a_at, &b, 2);
    joined(&c, b_at, &c, 2);
    until(|| lock(&b.routes).len() == 2);
    let stem = Message::Stem(Box::new(Tx::decode(&tx.encode()).unwrap()), nonce).encode();
    let packet =
        route::wrap(&[a.hop(), b.hop(), c.hop()], &[2, 1, 2], &stem, route::Kind::Packet, || [5; 32]).unwrap().0;
    // The wallet's own handoff: it says it is a client, hands the packet, and waits for the answer it asks.
    let sent = Instant::now();
    let other = wallet::hand(a_at, &[9; 32], None, packet.clone(), [8; 64]).unwrap_err();
    assert_eq!(other.kind(), std::io::ErrorKind::NotConnected, "a relay not the one named is handed nothing");
    wallet::hand(a_at, &a.hop().0, None, packet, [7; 64]).unwrap();
    until(|| lock(&c.pool).held(&tx.id()).is_some());
    // Each held it as long as its layer asked, and the last told all: none is on its first leg.
    assert!(sent.elapsed() >= Duration::from_secs(5) && lock(&c.stem).is_empty());
}

#[test]
fn a_wallet_reads_the_chain_through_three_relays_as_a_client() {
    use wallet::{Ledger, Viewer};
    let blocks = mine(5);
    let place = "127.0.0.1:1".parse().unwrap();
    let (a, a_at) = made("client-reads-a", &blocks, |_| true, |node| node.relaying(Some(place)));
    let ((b, b_at), (c, _)) = (node("client-reads-b", &blocks), node("client-reads-c", &blocks));
    joined(&b, a_at, &b, 5);
    joined(&c, b_at, &c, 5);
    until(|| lock(&a.routes).iter().any(|(.., on)| on.len() == 2) && lock(&b.routes).len() == 2);
    let mut wallet = reader(a_at).pinned(&a.hop().0).unwrap();
    wallet.client().unwrap();
    wallet.notices().unwrap();
    wallet.path = vec![a.hop(), b.hop(), c.hop()];
    let mut ledger = Ledger::new(Viewer::new(&[9; 32], 1));
    wallet.follow(&mut ledger, now, |_, _| [0; 32]).unwrap();
    assert_eq!(ledger.end.height, 5);
    assert_eq!(lock(&a.clients).len(), 1, "the link still holds its place");
}

#[test]
fn a_client_past_its_packet_budget_is_told_so_and_keeps_its_link() {
    let (relay, at) = serving("clients-budget", false);
    let (mut stream, mut seal, mut open) = linked(at);
    seal.send(&mut stream, &Message::Client.encode()).unwrap();
    for _ in 0..=PACKETS / PACKET {
        seal.send(&mut stream, &Message::Packet(vec![9; route::SIZES[0]]).encode()).unwrap();
    }
    seal.send(&mut stream, &Message::GetBlock([0; 64]).encode()).unwrap();
    // What the relay says first comes before the answer.
    let mut full = 0;
    loop {
        match Message::decode(&open.receive(&mut stream).unwrap()) {
            Some(Message::Missing(_)) => break,
            Some(Message::Refused(..)) => full += 1,
            _ => {}
        }
    }
    assert_eq!(full, 1, "the one packet past it went nowhere, and the wallet hears so");
    assert_eq!(lock(&relay.clients).len(), 1, "the link still holds its place");
}

#[test]
fn a_client_that_sends_a_transaction_is_dropped() {
    let (relay, at) = serving("clients-tx", false);
    let (mut stream, mut seal, _open) = linked(at);
    seal.send(&mut stream, &Message::Client.encode()).unwrap();
    until(|| lock(&relay.clients).len() == 1);
    seal.send(&mut stream, &Message::Tx(Box::new(payment(&relay)), 0).encode()).unwrap();
    until(|| lock(&relay.clients).is_empty());
    assert!(lock(&relay.pool).held(&payment(&relay).id()).is_none(), "nor is its transaction taken");
}

#[test]
fn a_payment_too_few_relays_are_left_for_is_said_to_be_untaken_only_where_one_took_nothing() {
    let (a, at, relays, [tx, _]) = locking("too-few");
    let mut wallet = reader(at);
    wallet.relays = lock(&a.forks).state().bonds().clone();
    // Three relays of three owners, none of which is there to be reached.
    let gone = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
    for (relay, n) in relays.iter().zip(1..) {
        let name = keys::node_name(relay.key());
        let bond = wallet.relays.registered().iter().find(|(_, held)| held.name == name).unwrap().0;
        let (key, signature) = (Box::new(*relay.key()), Box::new([0; peer::AM_SIGNATURE]));
        let route = route::Keys::new([n; 64], name).public();
        let mut notice = Notice { key, bond, place: gone, route, time: now(), signature };
        *notice.signature = relay.notice(&notice.signed(), [1; 32]);
        wallet.notices.push(notice);
        wallet.since.push((name, [n; keys::T_ADDR], 1));
    }
    wallet.height = a.height();
    let mut said = || wallet.stamped(Tx::decode(&tx.encode()).unwrap(), 0, [8; 32]).unwrap_err().to_string();
    assert_eq!(said(), wallet::UNTAKEN, "the first of three is not reached, and two are left");
    wallet.notices.pop();
    let mut said = || wallet.stamped(Tx::decode(&tx.encode()).unwrap(), 0, [8; 32]).unwrap_err().to_string();
    assert_eq!(said(), wallet::UNWRAPPED, "only two answered");
}

#[test]
fn a_registered_relay_s_notice_with_no_key_for_packets_is_not_taken() {
    let (a, _, relays, _) = locking("no-key");
    let name = keys::node_name(relays[0].key());
    let bond = lock(&a.forks).state().bonds().registered().iter().find(|(_, held)| held.name == name).unwrap().0;
    let notice = |route: [u8; route::KEY]| {
        let (key, signature) = (Box::new(*relays[0].key()), Box::new([0; peer::AM_SIGNATURE]));
        let mut notice = Notice { key, bond, place: "127.0.0.1:1".parse().unwrap(), route, time: now(), signature };
        *notice.signature = relays[0].notice(&notice.signed(), [1; 32]);
        notice
    };
    // This node is a relay too, so its own notice may be among them.
    let held = || a.relays().iter().any(|n| keys::node_name(&n.key) == name);
    assert!(!a.noticed(notice([0xff; route::KEY]), None) && !held());
    assert!(a.noticed(notice(route::Keys::new([1; 64], name).public()), None) && held());
}

#[test]
fn a_relay_no_bond_stands_for_says_nothing_and_its_notice_is_not_kept() {
    let (a, _) = node("unbonded", &mine(2));
    let place: SocketAddr = "127.0.0.1:1".parse().unwrap();
    assert!(a.bond().is_none() && !a.announce(place, None));
    let (key, route) = (Box::new(*a.identity.key()), a.hop().1);
    let mut notice =
        Notice { key, bond: [3; 64], place, route, time: now(), signature: Box::new([0; peer::AM_SIGNATURE]) };
    notice.signature = Box::new(a.identity.notice(&notice.signed(), [1; 32]));
    assert!(!a.noticed(notice, None) && a.relays().is_empty());
}

#[test]
fn a_peer_that_talks_nonsense_is_dropped() {
    let (node, at) = node("nonsense", &[]);
    let mut stream = TcpStream::connect(at).unwrap();
    let (mut seal, mut open) = link::connect(&mut stream, [7; 64]).unwrap();
    let mut says = || loop {
        let tag = open.receive(&mut stream).unwrap()[0];
        if tag != Message::Quiet.encode()[0] {
            break tag;
        }
    };
    // Who it is, a question for headers, its key for paths, a question for the relays it knows of.
    assert_eq!([says(), says(), says(), says()], [22, 0, 17, 24]);
    seal.send(&mut stream, &[9]).unwrap();
    // It goes on saying it is there, so the nonsense alone ends the link; what the node said before may still come.
    stays(stream.try_clone().unwrap(), seal);
    let start = Instant::now();
    while open.receive(&mut stream).is_ok() {
        assert!(start.elapsed() < Duration::from_secs(30), "it was kept");
    }
    assert_eq!(node.height(), 1, "block 0 alone");
}
