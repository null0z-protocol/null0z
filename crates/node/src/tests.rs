//! The node's tests: nodes on this machine talking over real links, on test chains.

use super::*;
use crate::line::Line;
use crate::locks::{Coin, Payment};
use crate::ours::Ours;
use crate::peers::{kept, pick, room, say, shown};
use crate::relays::{Guard, claimed, guarded, guards};
use chain::Header;
use mempool::Refused::{Clash, Invalid, Stamp};
use peer::{Lock, Peer};
use state::{Block, Reject, State};
use std::io::Write;
use std::sync::{Arc, LazyLock};
use std::time::Instant;
use tx::Paid;

#[cfg(feature = "relay-blocks")]
mod relayed;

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
    let node = opened(name, blocks, proof_ok, make);
    let (at, listening) = (listener.local_addr().unwrap(), node.clone());
    thread::spawn(move || listening.listen(&listener));
    (node, at)
}

/// The same, which does nothing by itself.
fn opened(name: &str, blocks: &[Block], proof_ok: ProofOk, make: impl FnOnce(Test) -> Test) -> Arc<Test> {
    opened_with(Machine::here(), name, blocks, proof_ok, make)
}

/// The same, whose calls to contracts `machine` runs.
fn opened_with(
    machine: Machine,
    name: &str,
    blocks: &[Block],
    proof_ok: ProofOk,
    make: impl FnOnce(Test) -> Test,
) -> Arc<Test> {
    let dir = std::env::temp_dir().join(format!("coin-node-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let work: Work = |_, _| [0; 32];
    let node = Arc::new(make(Node::open(&dir, false, machine, work, proof_ok).unwrap()));
    for b in blocks {
        lock(&node.forks).add(b, |_, _| [0; 32], now(), |_| true).unwrap();
    }
    node
}

/// The number a program gets for the last block names that block, which has one confirmation, as Bitcoin's does.
#[test]
fn the_calls_count_to_the_last_block_and_not_past_it() {
    for blocks in [vec![], mine(3)] {
        let (a, _) = node(&format!("rpc-count-{}", blocks.len()), &blocks);
        let call = |method: &str, params: &str| {
            ::rpc::parse(&rpc::called(&a, Some(method), &::rpc::parse(params).unwrap()).unwrap()).unwrap()
        };
        let (count, best) = (call("getblockcount", "[]").number().unwrap(), call("getbestblockhash", "[]"));
        let best = best.text().unwrap();
        assert_eq!(count, blocks.last().map_or(0, |last| last.header.height), "the last one's height");
        assert_eq!(call("getblockhash", &format!("[{count}]")).text(), Some(best));
        let next = ::rpc::parse(&format!("[{}]", count + 1)).unwrap();
        assert!(rpc::called(&a, Some("getblockhash"), &next).is_err(), "there is none after it");
        let last = call("getblock", &format!(r#"["{best}"]"#));
        assert_eq!((last.get("height").number(), last.get("confirmations").number()), (Some(count), Some(1)));
        let first = call("getblock", &format!(r#"["{}"]"#, call("getblockhash", "[0]").text().unwrap()));
        assert_eq!(first.get("confirmations").number(), Some(count + 1));
        let chain = call("getblockchaininfo", "[]");
        assert_eq!([chain.get("blocks").number(), chain.get("headers").number()], [Some(count); 2]);
        assert_eq!(call("getmininginfo", "[]").get("blocks").number(), Some(count));
    }
}

#[test]
fn a_wrong_of_a_relay_with_no_pay_held_stops_no_miner() {
    use coinbase::wrong::{PLACE, Proof, ROUTE, Said};
    let (a, _) = node("wrong-nothing", &mine(2));
    let said = |place: u8| Said {
        bond: [1; 64],
        place: [place; PLACE],
        route: Box::new([4; ROUTE]),
        time: now(),
        signature: Box::new([0; peer::AM_SIGNATURE]),
    };
    lock(&a.wrongs).push(Wrong { key: Box::new([7; peer::AM_KEY]), proof: Proof::Notices([said(1), said(2)]) });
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
    let node: Test = Node::open(&dir, false, Machine::here(), work, proof_ok).unwrap();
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

/// Of a peer's headers the hardest has its work and the next hardest lacks it: the peer is refused for that before its
/// chain is measured under the chain's lock, and no other header is hashed.
#[test]
fn headers_without_their_work_are_refused_before_they_are_measured() {
    static HASHED: Mutex<Vec<bool>> = Mutex::new(vec![]);
    static GOOD: Mutex<Vec<u8>> = Mutex::new(vec![]);
    let dir = std::env::temp_dir().join(format!("coin-node-{}-refused-early", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    // Only the last header's hash is work, but at `chain::START`, where any is.
    let work: Work = |_, bytes| {
        let good = *lock(&GOOD) == bytes;
        lock(&HASHED).push(good);
        [if good { 0 } else { 0xff }; 32]
    };
    let proof_ok: ProofOk = |_| true;
    // On one thread: with more, the first that falls short may come before the hardest is hashed.
    let node: Test = Node::open(&dir, false, Machine::here(), work, proof_ok).unwrap().checking(1);
    lock(&node.forks).add(&state::genesis(), |_, _| [0; 32], now(), |_| true).unwrap();
    // A second apart, until the last is harder than the one before it, and that one than the first.
    let harder = |h: &[Header]| matches!(h, [.., a, b] if chain::START < a.difficulty && a.difficulty < b.difficulty);
    let (mut headers, mut times) = (Vec::<Header>::new(), vec![chain::GENESIS_TIME]);
    while !harder(&headers) {
        assert!(headers.len() < 100, "the difficulty does not rise");
        let (height, time) = (times.len() as u64, times[times.len() - 1] + 1);
        headers.push(Header {
            version: state::VERSION,
            height,
            prev: headers.last().map_or(chain::GENESIS_ID, Header::id),
            time,
            difficulty: chain::difficulty(chain::GENESIS_TIME, (0, 0), height, &times, time),
            tree: [0; 64],
            state: [0; 64],
            last: [0; 64],
            txs: [0; 64],
            nonce: 0,
        });
        times.push(time);
    }
    *lock(&GOOD) = chain::blob(&headers[headers.len() - 1]).to_vec();
    let mut peer = Peer::new(&lock(&node.forks)).0;
    let at = SocketAddr::from(([192, 0, 2, 1], 1));
    assert!(node.heard(at, &mut peer, &Message::Headers(headers).encode()).is_err());
    assert!(peer.measuring(), "it was refused only once its chain was measured, under the chain's lock");
    assert_eq!(*lock(&HASHED), [true, false], "the hardest first, each once, and none after the one that falls short");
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
    let node: Test = Node::open(&dir, false, Machine::here(), work, proof_ok).unwrap();
    // A second apart, so the last is harder than the first: any hash is work at `chain::START`.
    let mut blocks = timed(9, 1, |height| chain::GENESIS_TIME + height);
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
            let hearing = scope.spawn(|| node.heard(at, &mut peer, &Message::Tip(tip.into()).encode()));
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
    paying(blocks, 1)
}

/// The same, each block's reward in as many notes as `parts`, which make it long.
fn paying(blocks: u64, parts: u64) -> Vec<Block> {
    timed(blocks, parts, dated)
}

/// The same, each block but the first at the time `dated` gives for its height.
fn timed(blocks: u64, parts: u64, dated: impl Fn(u64) -> u64) -> Vec<Block> {
    let mut state = State::default();
    let mined = (0..blocks).map(|_| {
        let height = state.height();
        if height == 0 {
            let b = state::genesis(); // every chain's first
            state.apply(&b, &[0; 32], now(), |_| true, &state::Machine::here()).unwrap();
            return b;
        }
        let header = Header {
            version: state::VERSION,
            height,
            prev: state.tip(),
            time: dated(height),
            difficulty: state.difficulty(dated(height)),
            tree: state.tree_after(&[]).unwrap(),
            state: state.root(),
            last: [0; 64],
            txs: [0; 64],
            nonce: 0,
        };
        let reward = money::reward(height);
        let part = |at| (MINER.clone(), reward / parts + if at == 0 { reward % parts } else { 0 });
        let coinbase = coinbase::pay(height, &(0..parts).map(part).collect::<Vec<_>>(), [1; 32]);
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
        state.apply(&b, &[0; 32], now(), |_| true, &state::Machine::here()).unwrap();
        b
    });
    mined.collect()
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
    let b: Arc<Test> =
        Arc::new(Node::open(&dir, false, Machine::here(), work, ok).unwrap().through(Some(proxy.to_string())));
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
    let alone = Node::open(&dir.with_extension("alone"), false, Machine::here(), work, ok).unwrap();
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
    let (blocks, peer) = (mine(6), "127.0.0.1:1".parse().unwrap());
    let (behind, _) = node("behind", &blocks[..3]);
    behind.told(peer, 5);
    assert!(!behind.synced(), "a peer is ahead and the last block is old");
    // Once it has what the peer said, or when no peer says more, it is caught up and mines.
    for block in &blocks[3..] {
        assert!(!behind.synced(), "on its way there");
        let mut forks = lock(&behind.forks);
        forks.add(block, |_, _| [0; 32], now(), |_| true).unwrap();
        behind.settled(&forks);
    }
    assert!(behind.synced());
    behind.told(peer, 6);
    assert!(!behind.synced());
    behind.told(peer, 2);
    assert!(behind.synced());
}

#[test]
fn a_height_no_chain_follows_keeps_a_node_from_mining_for_a_time_and_while_its_peer_is_linked() {
    let blocks = mine(3);
    let (told, at) = node("claimed", &blocks);
    let (stream, seal, _open) = linked(at);
    stays(stream, seal);
    until(|| lock(&told.peers).len() == 1);
    let stream = claims(&told, at, &blocks[2]);
    assert!(!told.synced());
    drop(stream);
    until(|| told.synced());
    // Said again on new links it wins no more time while another peer is linked: that goes by the node's own chain.
    told.moved.store(now() - HOLDS, Relaxed);
    for _ in 0..2 {
        let stream = claims(&told, at, &blocks[2]);
        assert!(told.synced(), "nothing came for `HOLDS`");
        drop(stream);
        until(|| lock(&told.claims).is_empty());
    }
}

/// The links of a computer that slept fall only once it wakes, so its first peer comes at once and finds an old chain.
#[test]
fn a_node_that_slept_waits_for_the_chain_of_the_first_peer_that_comes() {
    let blocks = mine(3);
    let (slept, at) = node("slept", &blocks);
    let before = linked(at);
    until(|| lock(&slept.peers).len() == 1);
    slept.moved.store(now() - 8 * 60 * 60, Relaxed);
    drop(before);
    until(|| lock(&slept.peers).is_empty());
    let _stream = claims(&slept, at, &blocks[2]);
    assert!(!slept.synced());
}

/// A link to `node` at `at` whose end says its last block is of the greatest height there is. The block before that is
/// not known here, so the node asks for headers, which never come.
fn claims(node: &Test, at: SocketAddr, like: &Block) -> TcpStream {
    let last = Header { height: u64::MAX, prev: [7; 64], ..like.header.clone() };
    let (mut stream, mut seal, _open) = linked(at);
    seal.send(&mut stream, &Message::Tip(Box::new(last)).encode()).unwrap();
    until(|| !lock(&node.claims).is_empty());
    stream
}

/// The time runs from the last long batch of headers that came, not from when the peer said its height.
#[cfg_attr(feature = "relay-blocks", ignore = "longer than the mined chain: a long batch is 100 headers")]
#[test]
fn a_longer_chain_keeps_a_node_from_mining_while_its_headers_come() {
    let (blocks, at) = (mine(TOLD as u64 + 1), "127.0.0.1:1".parse().unwrap());
    let behind = opened("headers-come", &blocks[..1], |_| true, |node| node);
    behind.told(at, TOLD as u64);
    let peer = Peer::new(&behind.chain()).0;
    let comes = |headers: usize| {
        behind.moved.store(now() - HOLDS, Relaxed);
        assert!(behind.synced(), "nothing came for `HOLDS`");
        let headers = blocks[1..=headers].iter().map(|block| block.header.clone()).collect();
        behind.measuring(at, &peer, &Message::Headers(headers)).unwrap();
        !behind.synced()
    };
    assert_eq!([comes(TOLD - 1), comes(TOLD), comes(TOLD)], [false, true, true]);
}

/// A relay's votes that wait for its chain to catch up wait no longer than mining does.
#[test]
fn a_height_no_chain_follows_keeps_the_votes_waiting_for_a_time() {
    let relay = opened("votes-wait", &mine(3), |_| true, |node| node);
    relay.told("127.0.0.1:1".parse().unwrap(), u64::MAX);
    relay.decided();
    assert!(lock(&relay.votes).catching_up());
    relay.moved.store(now() - HOLDS, Relaxed);
    relay.decided();
    assert!(!lock(&relay.votes).catching_up());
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
    paying_from(lock(&node.forks).state().tree().root())
}

/// The same from the pool with the root `anchor`.
fn paying_from(anchor: hash::Digest) -> Tx {
    let outputs = coinbase::pay(0, &[(MINER.clone(), 1), (MINER.clone(), 2)], [1; 32]).rewards;
    Tx {
        version: tx::VERSION,
        anchor,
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
        full: None,
        seals: vec![],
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
fn posting(tx: Tx, relay: &keys::Identity, owner: &keys::Spend) -> Tx {
    posted(tx, tx::Claim::new(relay, &keys::t_address(owner), UNTIL, [1; 32]), owner)
}

/// Until when a relay's word for its bond holds.
const UNTIL: u64 = chain::GENESIS_TIME + tx::Claim::LASTS / 2;

/// The same with the relay's word `claim`.
fn posted(tx: Tx, claim: tx::Claim, owner: &keys::Spend) -> Tx {
    posted_by(tx, claim, owner, money::BOND)
}

/// The same of a bond of this `value`.
fn posted_by(mut tx: Tx, claim: tx::Claim, owner: &keys::Spend, value: u64) -> Tx {
    let returns = [0, 1].map(|index| {
        let rho = tx::Bond::rho(&tx, index).unwrap();
        let note = note::Note { value, thing: note::Thing::NONE, rho, memo: [0; note::MEMO], lock: None };
        let (output, inner, inner2) = note::seal(&note, &MINER, [index; 32]);
        tx::Minted { value, inner, inner2, output }
    });
    tx.bond = Some(tx::Bond::post(claim, owner, returns));
    // A posting's public bytes are paid for by the step.
    tx.fee = tx.fee.max(tx.floor());
    tx.own(owner, [2; 32]);
    tx
}

/// The input that spends the first output of `tx`, `payer`'s, not signed yet.
#[cfg(feature = "test-network")]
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

/// The block of `time` after the chain that left `state`, with `txs`.
fn next(state: &State, txs: Vec<Tx>, time: u64) -> Block {
    let height = state.height();
    if height == 0 {
        return state::genesis();
    }
    let fees: u64 = txs.iter().map(|tx| tx.fee).sum();
    let header = Header {
        version: state::VERSION,
        height,
        prev: state.tip(),
        time,
        difficulty: state.difficulty(time),
        tree: state.tree_after(&txs).unwrap(),
        state: state.root(),
        last: [0; 64],
        txs: [0; 64],
        nonce: 0,
    };
    let coinbase = coinbase::pay(height, &[(MINER.clone(), money::reward(height) + fees)], [1; 32]);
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
    b
}

/// The file a new identity's seed is in is its owner's alone.
#[cfg(unix)]
#[test]
fn a_new_identity_is_read_by_its_owner_alone() {
    let dir = std::env::temp_dir().join(format!("coin-node-{}-identity-mode", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    identity(&dir).unwrap();
    let mode = std::os::unix::fs::PermissionsExt::mode(&std::fs::metadata(dir.join("identity")).unwrap().permissions());
    assert_eq!(mode & 0o777, 0o600);
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn a_wallet_reads_the_word_a_node_prints_with_its_links_once_a_height_is_set_for_them() {
    let dir = std::env::temp_dir().join(format!("coin-node-{}-word-read", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    // The last final block there takes links: its height, its ID, and that no relay votes after it.
    std::fs::write(dir.join("final"), [&money::LINKS_FROM.to_le_bytes()[..], &[0; 72]].concat()).unwrap();
    let owner = keys::t_address(&keys::transparent(&[4; 32], 0));
    let text = crate::word(&dir, &wallet::t_text(&owner)).unwrap().unwrap();
    let (claim, relay) = (wallet::claim_parse(&text).unwrap(), identity(&dir).unwrap());
    assert!(claim.holds(&owner) && claim.name() == keys::node_name(relay.key()));
    let end = turns::link(&claim.name(), &relay.links(claim.until), 0);
    assert_eq!(claim.end.as_deref(), (money::RELAYS_FROM != u64::MAX).then_some(&*end));
    assert!(wallet::claim_parse(&text[2..]).is_none() && wallet::claim_parse(&format!("{text}00")).is_none());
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
        let b = next(&state, txs, dated(state.height()));
        state.apply(&b, &[0; 32], now(), |_| true, &state::Machine::here()).unwrap();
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
            key: (*payer.ml_dsa.verification_key.as_ref()).into(),
            other: keys::t_other(&payer),
            signature: [0; keys::T_SIGNATURE].into(),
            locked: None,
            fallback: None,
            multi: None,
            unsigned: None,
        };
        let to = keys::t_address(&keys::transparent(&[to; 32], 0));
        let t_outputs = vec![tx::TOutput { value: money::COIN - tx::STEP, t_addr: to }];
        let (nullifiers, outputs, proof) = (vec![], vec![], vec![]);
        let mut tx = Tx { nullifiers, outputs, proof, t_inputs: vec![input], t_outputs, ..payment(&a) };
        let id = tx.id();
        tx.t_inputs[0].signature = keys::t_sign(&payer, &id, [4; 32]).into();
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
    until(|| words(&first) == 1); // it signs the first it sees, here or in its own loop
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
    until(|| words(&a, &first) == 1); // signed here or in its own loop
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
    let words = |tx: &Tx| lock(&a.locks).of(&named(tx)).len();
    sent(&first).unwrap();
    until(|| words(&first) == 1); // signed here or in its own loop
    assert!(a.mine(&Miner::Shielded(Box::new(MINER.clone())), 1, &a.work).unwrap());
    // A payment of the coin the first made, in the newest block: this relay alone had signed the first.
    let payer = keys::transparent(&[5; 32], 0);
    let input = tx::TInput {
        tx: first.id(),
        index: 0,
        key: (*payer.ml_dsa.verification_key.as_ref()).into(),
        other: keys::t_other(&payer),
        signature: [0; keys::T_SIGNATURE].into(),
        locked: None,
        fallback: None,
        multi: None,
        unsigned: None,
    };
    let to = keys::t_address(&keys::transparent(&[7; 32], 0));
    let t_outputs = vec![tx::TOutput { value: money::COIN - 2 * tx::STEP, t_addr: to }];
    let (nullifiers, outputs, proof) = (vec![], vec![], vec![]);
    let mut next = Tx { nullifiers, outputs, proof, t_inputs: vec![input], t_outputs, ..payment(&a) };
    let id = next.id();
    next.t_inputs[0].signature = keys::t_sign(&payer, &id, [4; 32]).into();
    std::thread::sleep(Duration::from_millis(1_100));
    sent(&next).unwrap();
    assert_eq!(words(&next), 0, "its coin is new, and no lock is known on the payment that made it");
    // Two more relays' words on the first come after its block.
    for relay in &relays[..2] {
        a.signed_by(word(relay, a.height(), first.id(), named(&first).1), None).unwrap();
    }
    // The first is locked all the same, so what it made is signed for.
    until(|| {
        a.sign();
        words(&next) == 1
    });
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
    assert_eq!(lock(&a.pool).public().len(), 1, "it may sign at once");
    until(|| {
        a.sign();
        lock(&a.locks).of(&named(&tx)).len() == 2
    });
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
        version: state::VERSION,
        height,
        prev: state.tip(),
        time,
        difficulty: state.difficulty(time),
        tree: state.tree_after(std::slice::from_ref(&tx)).unwrap(),
        state: state.root(),
        last: [0; 64],
        txs: [0; 64],
        nonce: 0,
    };
    let coinbase = coinbase::pay(height, &[(MINER.clone(), money::reward(height) + tx.fee)], [1; 32]);
    let mut b = Block {
        header,
        coinbase,
        reports: vec![],
        wrongs: vec![],
        txs: vec![tx],
        merge: vec![],
        results: vec![],
        link: None,
        round: 0,
    };
    b.header.txs = b.txs_root();
    let mut forks = a.chain_after(Some(&b));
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
    let mut a: Test = Node::open(&dir, false, Machine::here(), work, ok).unwrap();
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
fn a_call_to_a_full_contract_is_mined_and_every_node_does_it() {
    if !(tx::FULL_FROM..).contains(&FUNDED) {
        return; // not on a network where they have yet to begin
    }
    let ((a, a_at), (b, _)) = (node("calls", &mine(FUNDED)), node("called", &[]));
    let miner = Miner::Shielded(Box::new(MINER.clone()));
    let waits = |node: &Test, tx: &Tx| {
        let (forks, tx, nonce) = (lock(&node.forks), Tx::decode(&tx.encode()).unwrap(), mempool::stamp(tx));
        lock(&node.pool).add(tx, nonce, forks.state(), |_| true).unwrap();
    };
    let payer = keys::transparent(&[4; 32], 0);
    let coin = || tx::TOutput { value: money::COIN, t_addr: keys::t_address(&payer) };
    let paid = Tx { t_outputs: vec![coin(), coin(), coin()], ..payment(&a) };
    waits(&a, &paid);
    assert!(a.mine(&miner, 1, &a.work).unwrap());
    // The least program there is: its three exports, one page of memory, and yes to all.
    let program = [
        &b"\0asm\x01\0\0\0\x01\x06\x01\x60\x01\x7f\x01\x7f\x03\x03\x02\0\0\x05\x04\x01\x01\x01\x01"[..],
        b"\x07\x18\x03\x06memory\x02\0\x05place\0\0\x03run\0\x01\x0a\x0b\x02\x04\0\x41\0\x0b\x04\0\x41\x01\x0b",
    ]
    .concat();
    let puts = |index: u32| {
        let input = tx::TInput {
            tx: paid.id(),
            index,
            key: (*payer.ml_dsa.verification_key.as_ref()).into(),
            other: keys::t_other(&payer),
            signature: [0; keys::T_SIGNATURE].into(),
            locked: None,
            fallback: None,
            multi: None,
            unsigned: None,
        };
        let full = tx::Full {
            to: tx::To::New(program.clone()),
            words: vec![],
            coins: 5_000,
            lays: tx::DEPOSIT,
            gives: vec![],
            back: keys::t_address(&payer),
            least: (0, vec![]),
            until: FUNDED + 100,
            most: 1_000_000,
            names: tx::full::Names::new(),
        };
        let fee = full.floor();
        let t_outputs = vec![tx::TOutput { value: money::COIN - 5_000 - tx::DEPOSIT - fee, ..coin() }];
        let (nullifiers, outputs, proof) = (vec![], vec![], vec![]);
        let mut tx = Tx { nullifiers, outputs, proof, t_inputs: vec![input], t_outputs, fee, ..payment(&a) };
        tx.full = Some(full);
        tx.t_inputs[0].signature = keys::t_sign(&payer, &tx.id(), [4; 32]).into();
        tx
    };
    let first = puts(0);
    waits(&a, &first);
    assert!(a.mine(&miner, 1, &a.work).unwrap());
    let has = |node: &Test, tx: &Tx| lock(&node.forks).state().contract(&tx.contract().unwrap()).map(|has| has.coins);
    assert_eq!((a.height(), has(&a, &first)), (FUNDED + 2, Some(5_000)));
    joined(&b, a_at, &b, FUNDED + 2);
    assert_eq!(has(&b, &first), Some(5_000));

    // A wallet with those coins calls it on what the node says of it, and follows the block as any other.
    let mut ledger = wallet::Ledger::new(wallet::Viewer::new(&[4; 32], 1));
    ledger.t_addrs = vec![keys::t_address(&payer)];
    reader(a_at).follow(&mut ledger, now, |_, _| [0; 32]).unwrap();
    let to = tx::To::At(first.contract().unwrap());
    let (gives, from) = (vec![], vec![]);
    let calling = wallet::calling::Calling { by: 0, to, words: vec![], coins: 7_000, gives, from, payer: None };
    let mut asked = reader(a_at);
    let ready = calling.ready(&ledger, |question| asked.answer(question)).unwrap();
    let (done, again) = (ready.done.clone(), ready.signed(&[4; 32], [5; 32]));
    assert!(done.yes && again.t_inputs[0].tx == paid.id() && again.t_inputs[0].index == 1, "the largest coin");
    waits(&a, &again);
    assert!(a.mine(&miner, 1, &a.work).unwrap());
    assert_eq!(has(&a, &first), Some(12_000));
    reader(a_at).follow(&mut ledger, now, |_, _| [0; 32]).unwrap();
    assert_eq!(ledger.public.iter().filter(|coin| coin.tx == again.id()).count(), 1, "its change");

    // Where the machine does not start, or the program fails on the call, the block is mined without it and with the
    // other payment. The call waits here no more. Blocks with calls are taken in as anywhere.
    let fails = || -> std::io::Result<(TcpStream, TcpStream)> { panic!("a call that fails") };
    let machines = [Machine::apart(std::process::Command::new("no such program")), Machine::reached(fails)];
    // The second has the block of the first by way of `a` before it mines its own.
    for (n, (name, machine)) in (0u8..).zip(["no-machine", "call-fails"].into_iter().zip(machines)) {
        let height = FUNDED + 3 + u64::from(n);
        let without = |mut node: Test| {
            node.machine = Arc::new(machine);
            node
        };
        let (c, _) = made(name, &[], |_| true, without);
        joined(&c, a_at, &c, height);
        let (second, other) = (puts(2), Tx { nullifiers: vec![[3 + 2 * n; 64], [4 + 2 * n; 64]], ..payment(&c) });
        waits(&c, &second);
        waits(&c, &other);
        assert!(c.mine(&miner, 1, &c.work).unwrap());
        assert_eq!((c.height(), has(&c, &second), lock(&c.pool).waiting()), (height + 1, None, 0));
        let forks = lock(&c.forks);
        let b = forks.block(&forks.state().tip()).unwrap();
        assert_eq!(b.txs.iter().map(Tx::id).collect::<Vec<_>>(), [other.id()]);
    }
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

/// Red if a payment of a block mined here that the program failed on is in the next one, or waits no more.
#[test]
fn a_payment_of_a_mined_block_the_program_fails_on_is_left_out_of_the_next_one_and_waits_on() {
    static FAILS: AtomicBool = AtomicBool::new(false);
    let proof_ok: ProofOk = |_| {
        assert!(!FAILS.load(Relaxed), "a check that fails");
        true
    };
    let (a, _) = checking("fault-mined", &mine(FUNDED), proof_ok);
    let (miner, tx) = (Miner::Shielded(Box::new(MINER.clone())), payment(&a));
    let other = Tx { nullifiers: vec![[3; 64], [4; 64]], ..payment(&a) };
    let waits = |tx: &Tx| {
        let (copy, forks) = (Tx::decode(&tx.encode()).unwrap(), lock(&a.forks));
        lock(&a.pool).add(copy, mempool::stamp(tx), forks.state(), |_| true).unwrap();
    };
    waits(&tx);
    // It waits no more as the block is found, so its proof is checked with that.
    let fails = |_: &[u8; 32], _: &[u8]| {
        lock(&a.pool).drops(&tx.id());
        FAILS.store(true, Relaxed);
        [0; 32]
    };
    let height = a.height();
    assert!(!a.mine(&miner, 1, fails).unwrap() && a.height() == height);
    FAILS.store(false, Relaxed);
    waits(&tx);
    waits(&other);
    assert!(a.mine(&miner, 1, &a.work).unwrap());
    let forks = lock(&a.forks);
    let b = forks.block(&forks.state().tip()).unwrap();
    assert_eq!(b.txs.iter().map(Tx::id).collect::<Vec<_>>(), [other.id()]);
    assert!(lock(&a.pool).held(&tx.id()).is_some());
}

/// Red if a node goes on once a panic left its chain half changed, if it ends without a word of the block that was over,
/// or if it runs into that block again as it starts anew. The node ends its program, so the test runs itself once more as
/// a program of its own, on the folder that `HALF_CHANGED` names.
#[test]
fn a_node_ends_at_a_half_changed_chain_and_starts_again_without_the_block_that_was_over() {
    let open = |dir: &Path, proof_ok: ProofOk| -> Test {
        Node::open(dir, false, Machine::here(), (|_, _| [0; 32]) as Work, proof_ok).unwrap()
    };
    if let Some(dir) = std::env::var_os("HALF_CHANGED").map(std::path::PathBuf::from) {
        let (node, heavier) = (open(&dir, |_| true), std::fs::read(dir.join("heavier")).unwrap());
        // What is wrong with the state is so in this run alone: the block files have the whole chain.
        std::fs::remove_file(dir.join("snapshot")).unwrap();
        let adds = || lock(&node.forks).add(&Block::decode(&heavier).unwrap(), |_, _| [0; 32], now(), |_| true);
        assert!(thread::scope(|scope| scope.spawn(adds).join().is_err()), "a thread dies in the middle of a change");
        drop(node.chain());
        return;
    }

    let node = opened("half-changed", &mine(FUNDED), |_| true, |node| node);
    let dir = std::env::temp_dir().join(format!("coin-node-{}-half-changed", std::process::id()));
    let mut forks = lock(&node.forks);
    let mut theirs = forks.state().clone();
    let paid = next(&theirs, vec![paying_from(theirs.tree().root())], dated(FUNDED));
    let beside = next(&theirs, vec![], dated(FUNDED));
    theirs.apply(&beside, &[0; 32], now(), |_| true, &Machine::here()).unwrap();
    let heavier = next(&theirs, vec![], dated(FUNDED + 1));
    for (b, leads) in [(&paid, true), (&beside, false)] {
        assert_eq!(forks.add(b, |_, _| [0; 32], now(), |_| true), Ok(leads));
    }
    forks.snapshot().unwrap().write().unwrap();
    drop(forks);
    drop(node);
    // The height of its state, the first of that state's bytes, is none now: `paid` cannot be taken off it, which shows
    // once the change has begun.
    let mut snapshot = std::fs::read(dir.join("snapshot")).unwrap();
    assert_eq!(snapshot[32..40], (FUNDED + 1).to_le_bytes());
    snapshot[32..40].fill(0);
    std::fs::write(dir.join("snapshot"), snapshot).unwrap();
    std::fs::write(dir.join("heavier"), heavier.encode()).unwrap();

    let mut program = std::process::Command::new(std::env::current_exe().unwrap());
    let name = "tests::a_node_ends_at_a_half_changed_chain_and_starts_again_without_the_block_that_was_over";
    program.args(["--exact", "--nocapture", name]).env("HALF_CHANGED", &dir).stdin(std::process::Stdio::null());
    program.stdout(std::process::Stdio::null()).stderr(std::fs::File::create(dir.join("said")).unwrap());
    #[cfg(windows)]
    std::os::windows::process::CommandExt::creation_flags(&mut program, 0x0800_0000); // no window of its own
    let (mut child, begun) = (program.spawn().unwrap(), Instant::now());
    let ended = loop {
        if let Some(ended) = child.try_wait().unwrap() {
            break ended;
        }
        if begun.elapsed() > Duration::from_secs(60) {
            child.kill().unwrap();
            panic!("the node goes on");
        }
        thread::sleep(Duration::from_millis(20));
    };
    let (said, id) = (std::fs::read_to_string(dir.join("said")).unwrap(), paid.header.id());
    println!("{said}");
    assert_eq!(ended.code(), Some(1), "it ends by itself, and not as a test that fails");
    assert!(said.contains(&format!("a fault over the block {} at height {FUNDED}", hex(&id))));
    assert_eq!(std::fs::read(dir.join("refused")).unwrap(), [&id[..], &[0]].concat());

    // Were it judged, its proof would be false and the block forgotten.
    let node = open(&dir, |_| false);
    assert!(lock(&node.forks).half().is_none());
    let forks = node.chain();
    assert_eq!(forks.state().tip(), heavier.header.id());
    assert!(forks.refuses(&id) && forks.header(&id).is_some(), "refused unjudged");
    assert!(!dir.join("refused").exists(), "with nothing final, at one start alone");
    drop(forks);
    drop(node);
    let _ = std::fs::remove_dir_all(&dir);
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
    let stream = TcpStream::connect(at).unwrap();
    // A question nobody answers fails its test and does not hang it.
    stream.set_read_timeout(Some(Duration::from_secs(60))).unwrap();
    let mut wallet = wallet::Node::connect(stream, [lot; 64]).unwrap();
    wallet.checkpoint = None;
    wallet
}

#[test]
fn a_wallet_reads_bare_to_the_checkpoint_and_leaves_a_chain_that_misses_it() {
    let blocks = mine(5);
    let (_a, at) = node("bare", &blocks);
    // The height read to, and how many headers' work was looked at.
    let read = |(height, id)| {
        let mut wallet = reader(at);
        wallet.checkpoint = Some((height, id, [0; 64]));
        let mut ledger = wallet::Ledger::new(wallet::Viewer::new(&[9; 32], 1));
        let worked = AtomicU64::new(0);
        let work = |_: &[u8; 32], _: &[u8]| {
            worked.fetch_add(1, Relaxed);
            [0; 32]
        };
        wallet.follow(&mut ledger, now, work).map(|_| (ledger.end.height, worked.into_inner()))
    };
    assert_eq!(read((4, blocks[4].header.id())).unwrap(), (5, 0), "every block to the checkpoint, bare");
    assert_eq!(read((2, blocks[2].header.id())).unwrap(), (5, 2), "above it each block's work is looked at");
    assert!(read((4, [1; 64])).is_err(), "a chain that does not reach the ID built in");
}

#[cfg_attr(feature = "relay-blocks", ignore = "longer than the mined chain: a checkpoint lies 288 blocks deep")]
#[test]
fn a_releases_checkpoint_is_made_over_every_headers_work() {
    let blocks = mine(wallet::UNDER + 6);
    let (_a, at) = node("checkpoint-made", &blocks);
    // The program that makes it carries a checkpoint of its own, at block 4.
    let link = || {
        let mut wallet = reader(at);
        wallet.checkpoint = Some((4, blocks[4].header.id(), [0; 64]));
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

#[cfg_attr(feature = "relay-blocks", ignore = "longer than the mined chain: an answer has 2,000 headers")]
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

/// The headers' work is done while their blocks are still to come, once each: a node that gives no block before all of it
/// is done is read whole.
#[test]
fn the_work_of_headers_is_done_while_their_blocks_are_on_the_way() {
    let blocks = mine(50);
    let (node, _) = node("work-ahead", &blocks);
    let (listener, worked) = (TcpListener::bind("127.0.0.1:0").unwrap(), Arc::new(AtomicU64::new(0)));
    let (at, done) = (listener.local_addr().unwrap(), Arc::clone(&worked));
    thread::spawn(move || {
        let mut stream = listener.accept().unwrap().0;
        let (mut seal, mut open) = link::accept(&mut stream, [1; 32]).unwrap();
        while let Ok(said) = open.receive(&mut stream) {
            let ask = Message::decode(&said).unwrap();
            if matches!(ask, Message::GetBody(_)) {
                until(|| done.load(Relaxed) == 50);
            }
            let answer = peer::served(&ask, &node.chain()).unwrap();
            seal.send(&mut stream, &answer.encode()).unwrap();
        }
    });
    let mut ledger = wallet::Ledger::new(wallet::Viewer::new(&[9; 32], 1));
    let work = |_: &[u8; 32], _: &[u8]| {
        worked.fetch_add(1, Relaxed);
        [0; 32]
    };
    reader(at).follow(&mut ledger, now, work).unwrap();
    assert_eq!((ledger.end.height, worked.load(Relaxed)), (50, 50));
}

/// A header without the work it claims ends the reading in its turn: the blocks before it are taken, and no work is begun
/// for those after it once that is seen.
#[test]
fn a_header_without_its_work_is_refused_in_its_turn_with_the_blocks_before_it_taken() {
    // A second apart, so that the difficulty rises: at 1 every hash is enough.
    let blocks = timed(30, 1, |height| chain::GENESIS_TIME + height);
    let under = chain::blob(&blocks[20].header);
    assert!(blocks[20].header.difficulty > 1);
    let (_a, at) = node("work-none", &blocks);
    for checkers in [1, 4] {
        let (mut wallet, worked) = (reader(at), AtomicU64::new(0));
        wallet.checkers = checkers;
        let mut ledger = wallet::Ledger::new(wallet::Viewer::new(&[9; 32], 1));
        let work = |_: &[u8; 32], bytes: &[u8]| {
            worked.fetch_add(1, Relaxed);
            if bytes == under { [0xff; 32] } else { [0; 32] }
        };
        assert_eq!(wallet.follow(&mut ledger, now, work).unwrap_err().kind(), ErrorKind::InvalidData);
        assert_eq!(ledger.end.height, 20);
        assert!(checkers > 1 || worked.into_inner() == 21, "none after it by one thread");
    }
}

/// A phone's reading hashes the newest headers and a part of the rest, takes no block of a chain that lacks work among
/// those, and hashes every header once it was shown one such.
#[cfg_attr(feature = "relay-blocks", ignore = "longer than the mined chain: the newest 120 are all hashed")]
#[test]
fn a_reading_that_spares_work_is_let_do_so_until_it_is_shown_a_header_without_it() {
    const TOP: usize = 120;
    let mark = std::env::temp_dir().join(format!("coin-node-{}-spares.unworked", std::process::id()));
    let _ = std::fs::remove_file(&mark);
    let _ = std::fs::remove_file(mark.with_extension("bare"));
    let saved = Arc::new(Mutex::new(vec![]));
    // Which heights' work was asked for, the headers `bare` says being without theirs, and how the reading ended.
    let read = |at, blocks: &[Block], bare: &(dyn Fn(usize) -> bool + Sync)| {
        let (mut wallet, asked) = (reader(at), Mutex::new(vec![]));
        (wallet.sparing, wallet.checkers) = (Some(mark.clone()), 1);
        let keeps = Arc::clone(&saved);
        wallet.part = Some(Box::new(move |view: &[u8]| lock(&keeps).push(view.len())));
        let mut ledger = wallet::Ledger::new(wallet::Viewer::new(&[9; 32], 1));
        let work = |_: &[u8; 32], bytes: &[u8]| {
            let height = blocks.iter().position(|block| chain::blob(&block.header) == bytes).unwrap();
            lock(&asked).push(height);
            if bare(height) { [0xff; 32] } else { [0; 32] }
        };
        let ended = wallet.follow(&mut ledger, now, work).map(drop).map_err(|e| e.kind());
        let mut asked = asked.into_inner().unwrap();
        asked.sort_unstable();
        (ended, ledger.end.height, asked)
    };
    let blocks = timed(520, 1, |height| chain::GENESIS_TIME + height);
    assert!(blocks[1..].iter().all(|block| block.header.difficulty > 0) && blocks[20].header.difficulty > 1);
    let (_a, at) = node("spares", &blocks);
    let (ended, height, asked) = read(at, &blocks, &|_| false);
    assert_eq!((ended, height), (Ok(()), 520));
    assert!(asked.ends_with(&(520 - TOP..520).collect::<Vec<_>>()), "the newest, all");
    assert!((TOP + 40..TOP + 180).contains(&asked.len()), "one in four of the 400 under them: {}", asked.len());
    assert!(!mark.exists());
    // One among the newest: nothing is taken, and none of the rest is hashed for it.
    let (ended, height, asked) = read(at, &blocks, &|height| height == 519);
    assert_eq!((ended, height), (Err(ErrorKind::InvalidData), 0));
    assert!(mark.exists() && asked.len() <= TOP);
    // From then on every header, by whatever node. This chain's end is long ago, so the mark stays.
    let (ended, _, asked) = read(at, &blocks, &|_| false);
    assert!(ended.is_ok() && asked == (0..520).collect::<Vec<_>>() && mark.exists());
    assert_eq!(std::mem::take(&mut *lock(&saved)).len(), 1, "a reading that hashes all is saved as it goes");
    // Many under the newest, past the first part of a reading, one of which is drawn but for a chance of 1 in 10^11: what
    // was read before it is not saved.
    std::fs::remove_file(&mark).unwrap();
    let (ended, height, _) = read(at, &blocks, &|height| (310..400).contains(&height));
    assert!(ended == Err(ErrorKind::InvalidData) && height < 400 && mark.exists());
    assert!(lock(&saved).is_empty());
    // Where no mark could be written every header is hashed.
    std::fs::remove_file(&mark).unwrap();
    std::fs::create_dir(mark.with_extension("trial")).unwrap();
    assert_eq!(read(at, &blocks, &|_| false).2.len(), 520);
    std::fs::remove_dir(mark.with_extension("trial")).unwrap();
    lock(&saved).clear();
    // The header found so is hashed at once wherever it comes again, though it is not among the newest nor drawn.
    std::fs::write(mark.with_extension("bare"), blocks[7].header.id()).unwrap();
    let (ended, height, asked) = read(at, &blocks, &|height| height == 7);
    assert!((ended, height) == (Err(ErrorKind::InvalidData), 0) && asked == [7]);
    assert_eq!(std::fs::read(&mark).unwrap(), [blocks[7].header.id(); 2].concat());
    // Level with a chain that ends now, the next reading spares again.
    let recent = timed(200, 1, |height| now() - 200 + height);
    let (_b, at) = node("spares-now", &recent);
    let (ended, _, asked) = read(at, &recent, &|_| false);
    assert!(ended.is_ok() && asked.len() == 200 && !mark.exists());
}

#[cfg_attr(feature = "relay-blocks", ignore = "longer than the mined chain: a part is 300 blocks")]
#[test]
fn a_reading_that_is_stopped_goes_on_from_the_part_it_saved() {
    use wallet::{Ledger, PART, Viewer};
    static REACHED: AtomicU64 = AtomicU64::new(0);
    static END: AtomicU64 = AtomicU64::new(0);
    let blocks = mine(2 * PART + 100);
    let (_a, at) = node("part", &blocks);
    let (saved, taken) = (Arc::new(Mutex::new(vec![])), AtomicU64::new(0));
    let work = |_: &[u8; 32], _: &[u8]| {
        taken.fetch_add(1, Relaxed);
        [0; 32]
    };
    let mut wallet = reader(at);
    // The wallet locks a little past the second part.
    wallet.reached = Some(&REACHED);
    wallet.halt = Some(|| REACHED.load(Relaxed) == 2 * PART + 50);
    let keeps = Arc::clone(&saved);
    wallet.part = Some(Box::new(move |view: &[u8]| lock(&keeps).push(view.to_vec())));
    let mut ledger = Ledger::new(Viewer::new(&[9; 32], 1));
    assert_eq!(wallet.follow(&mut ledger, now, work).unwrap_err().kind(), ErrorKind::Interrupted);
    // What it saved last is the chain to the second part, and a reading from it takes the rest alone.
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
fn a_wallet_reads_long_blocks_through_three_nodes_and_as_often_as_it_asks() {
    use wallet::{Ledger, Viewer};
    // More bytes than one answer holds, so the wallet asks for the rest.
    let blocks = paying(40, 16);
    let bytes: usize = blocks.iter().map(|block| block.unsigned().len()).sum();
    assert!(bytes > 2 * peer::ANSWERS, "{bytes} bytes of blocks");
    let ((a, a_at), (b, b_at), (c, _)) = (node("long-a", &blocks), node("long-b", &blocks), node("long-c", &blocks));
    joined(&b, a_at, &b, 40);
    joined(&c, b_at, &c, 40);
    until(|| lock(&a.routes).iter().any(|(.., on)| on.len() == 2) && lock(&b.routes).len() == 2);
    let mut wallet = reader(a_at);
    wallet.path = vec![a.hop(), b.hop(), c.hop()];
    // Many more questions than ways back one peer has: its oldest goes for each new one.
    for _ in 0..=BACKS {
        assert_eq!(wallet.at_height(39).unwrap(), Some(blocks[39].header.id()));
    }
    let mut ledger = Ledger::new(Viewer::new(&[9; 32], 1));
    wallet.follow(&mut ledger, now, |_, _| [0; 32]).unwrap();
    assert_eq!(ledger.end.height, 40);
    assert_eq!((lock(&a.backs).len(), lock(&b.backs).len()), (BACKS, BACKS));
    // Asked from a later byte, the last answers with how long the whole is and the rest from there.
    let mut stream = TcpStream::connect(a_at).unwrap();
    let (mut seal, mut open) = link::connect(&mut stream, [8; 64]).unwrap();
    let mut part = |from: usize| {
        let (asks, lot) = ([Message::GetLight(blocks[39].header.id())], [u8::from(from > 0); 64]);
        let (mut asking, ask) = peer::Asking::new(&wallet.path, &asks, (from, route::CHUNKS), &lot).unwrap();
        seal.send(&mut stream, &ask.encode()).unwrap();
        loop {
            let said = Message::decode(&open.receive(&mut stream).unwrap()).unwrap();
            if let Some(part) = asking.take(said).unwrap() {
                break part;
            }
        }
    };
    let block = peer::joined(&[Message::Light(Box::new(Block::decode(&blocks[39].light()).unwrap()))]);
    let long = (block.len() as u64).to_le_bytes();
    assert!(part(0) == [&long[..], &block].concat(), "the whole block");
    assert!(part(1_000) == [&long[..], &block[1_000..]].concat(), "the rest of it");
    // Past the first one's count the wallet is told so, and does not wait for an answer that will not come.
    *lock(&a.questions) = vec![(a_at.ip(), now(), QUESTIONS)];
    assert_eq!(wallet.at_height(39).unwrap_err().kind(), ErrorKind::ResourceBusy);
}

/// What a full table of ways back costs a relay: a chunk whose way is the last looked at, and a question handed on, each
/// with the table empty and full.
#[test]
#[ignore = "a timing: run alone, with --nocapture"]
fn a_chunk_and_a_question_by_a_full_table_of_ways_back() {
    let blocks = mine(5);
    let ((a, a_at), (b, _)) = (node("ways-a", &blocks), node("ways-b", &blocks));
    joined(&b, a_at, &b, 5);
    until(|| a.next(&b.hop().0).is_some());
    let (hops, from) =
        ([a.hop(), b.hop(), a.hop()], |n: usize| SocketAddr::from(([10, 0, 0, 1], u16::try_from(n).unwrap() + 1)));
    let wrapped = || route::wrap(&hops, &[], &[], route::Kind::Ask, || *random::<32>().unwrap()).unwrap().1;
    let ways = std::iter::repeat_with(wrapped).flatten().take(WAYS_BACK - 1).enumerate();
    let ways: Vec<_> = ways.map(|(n, back)| (from(n / BACKS), 0, from(n / BACKS), n as u64, back, now(), 0)).collect();
    let timed = |of: &str, full: &str, calls: u32, call: &mut dyn FnMut(u32)| {
        let began = Instant::now();
        (0..calls).for_each(call);
        eprintln!("{of}, table {full}: {:.1} us", began.elapsed().as_secs_f64() * 1e6 / f64::from(calls));
    };
    let both = |full: &str, lot: u8| {
        let mut chunks: Vec<_> = (0..500).map(|_| Message::Back(u64::MAX, 0, vec![0; route::CHUNK])).collect();
        timed("a chunk", full, 500, &mut |_| a.routed(from(900), chunks.pop().unwrap()));
        let asked = |n: u32| {
            let lot = hash::hash(hash::Tag::Route, &[&[lot], &n.to_le_bytes()]);
            peer::Asking::new(&hops, &[Message::GetRelays], (0, 1), &lot).unwrap().1
        };
        let mut asks: Vec<_> = (0..200).map(asked).collect();
        timed("a question", full, 200, &mut |_| {
            a.routed(from(901), asks.pop().unwrap());
            // Its own way goes again, so the table stays as long as it was.
            lock(&a.backs).pop_if(|way| way.0 == from(901)).expect("handed on");
        });
    };
    both("empty", 1);
    *lock(&a.backs) = ways;
    lock(&a.questions).clear();
    both("full", 2);
    assert_eq!(lock(&a.backs).len(), WAYS_BACK - 1);
}

#[test]
fn a_packet_a_question_and_a_chunk_each_fill_one_step_of_a_padded_link() {
    let (_relay, at) = serving("steps", false);
    let (_stream, mut seal, _open) = linked(at);
    seal.pad();
    let mut long = |message: &Message| {
        let mut wire = vec![];
        seal.send(&mut wire, &message.encode()).unwrap();
        wire.len() - 4 - 16
    };
    for (size, step) in route::SIZES.into_iter().zip([1 << 13, 1 << 16, 1 << 20, 1 << 20]) {
        let sent = [Message::Packet(vec![0; size]), Message::Ask(1, vec![0; size])].map(|message| long(&message));
        assert_eq!(sent, [step; 2], "beside its length and its seal");
    }
    assert_eq!(long(&Message::Back(1, 0, vec![0; route::CHUNK])), 1 << 16);
}

#[test]
fn a_wallet_reads_seventy_blocks_through_three_nodes_in_six_questions() {
    use wallet::{Ledger, Viewer};
    // Four questions that are full and one that is not: the next limit of a reading is its 120 newest headers.
    let blocks = mine(70);
    let ((a, a_at), (b, b_at), (c, _)) =
        (node("seventy-a", &blocks), node("seventy-b", &blocks), node("seventy-c", &blocks));
    joined(&b, a_at, &b, 70);
    joined(&c, b_at, &c, 70);
    until(|| lock(&a.routes).iter().any(|(.., on)| on.len() == 2) && lock(&b.routes).len() == 2);
    let mut wallet = reader(a_at);
    wallet.path = vec![a.hop(), b.hop(), c.hop()];
    let mut ledger = Ledger::new(Viewer::new(&[9; 32], 1));
    // The first relay's count of the wallet's questions, from a minute that does not end: of its ways back it lets one
    // go once an answer's last chunk has passed.
    *lock(&a.questions) = vec![(a_at.ip(), u64::MAX / 2, 0)];
    wallet.follow(&mut ledger, now, |_, _| [0; 32]).unwrap();
    assert_eq!(ledger.end.height, 70);
    let asked = lock(&a.questions)[0].2;
    assert_eq!(asked, 1 + 70_u32.div_ceil(16), "the headers in one answer, then 16 blocks in each");
}

#[test]
fn a_check_passes_a_relay_that_gives_what_a_wallet_reads_and_one_that_makes_no_report_is_told_of() {
    // More than a wallet about to pay reads on over (`wallet::SETTLED`), and more questions than one holds the wrong
    // block.
    let blocks = mine(70);
    let ids: Vec<[u8; 64]> = blocks.iter().map(|block| block.header.id()).collect();
    // Only a relay takes clients, as the check comes to its guard.
    let place = "127.0.0.1:1".parse().unwrap();
    let (a, a_at) = made("ask-a", &blocks, |_| true, |node| node.relaying(Some(place)));
    let ((b, b_at), (c, _)) = (node("ask-b", &blocks), node("ask-c", &blocks));
    joined(&b, a_at, &b, 70);
    joined(&c, b_at, &c, 70);
    until(|| lock(&a.routes).iter().any(|(.., on)| on.len() == 2) && lock(&b.routes).len() == 2);
    noticed(&a, &a, a_at);
    let (guard, path) = (lock(&a.notices)[0].clone(), [a.hop(), b.hop(), c.hop()]);
    let from = (ids[0], 0);
    let asked = |deep: &[[u8; 64]], last, pause| {
        let by = Instant::now() + Duration::from_secs(60);
        let reading = check::Reading { from, deep, paying: false, by };
        check::question(&guard, &path, reading, last, (1, pause))
    };
    let takes = |pause| {
        let began = Instant::now();
        assert_eq!(asked(&ids[1..], true, pause), check::Outcome::Passed);
        began.elapsed()
    };
    // More than twice as long as the questions take by themselves here, so that it is the pause that shows. All 69 may
    // come after the last question, and a guard drops a client that says nothing for `SILENT`: a third of it at most.
    let pause = (takes(Duration::ZERO) / 30).clamp(Duration::from_millis(1), SILENT / 3 / 69);
    assert!(takes(pause) >= 69 * pause, "each block given the time a wallet takes over it");
    // As before a payment, from this far behind it reads no block.
    let paying = check::Reading { from, deep: &ids[1..], paying: true, by: Instant::now() };
    assert_eq!(check::question(&guard, &path, paying, true, (1, Duration::ZERO)), check::Outcome::Passed);
    for last in [true, false] {
        let over = check::Reading { from, deep: &ids[1..], paying: false, by: Instant::now() };
        assert_eq!(
            check::question(&guard, &path, over, last, (1, Duration::ZERO)),
            check::Outcome::Failed,
            "its time over"
        );
    }
    let other = [&ids[1..50], &[[9; 64]], &ids[51..]].concat();
    let ends = |last| asked(&other, last, Duration::ZERO);
    assert_eq!((ends(true), ends(false)), (check::Outcome::Failed, check::Outcome::NotRun));
    // A middle that hands no question on fails, though its packets and what it gives as a last are right: no other try
    // would show it.
    let (gone, by) = (([3; 32], route::Keys::new([3; 64], [3; 32]).public()), Instant::now() + check::WAIT);
    let reading = check::Reading { from, deep: &ids[1..], paying: false, by };
    let silent = check::question(&guard, &[path[0], gone, path[2]], reading, false, (1, Duration::ZERO));
    assert_eq!(silent, check::Outcome::Failed);
    a.report(5, &check::Check::new([1; 32], 0, 1), [0; 32]);
    assert_eq!(a.ended().as_deref(), Some("check of stretch 5: question, private, public"));
    assert_eq!((a.ended(), a.checked().0), (None, (0, 0, 0)), "told once, and no report made");
}

/// A node this test plays on `chain`, for one link: where it is, and the questions it was asked. The one of the number
/// `out` it leaves out: it ends the link there, or says nothing of use.
fn played(chain: &Arc<Test>, out: Option<(usize, bool)>) -> (SocketAddr, Arc<Mutex<Vec<Vec<u8>>>>) {
    let (listener, asked) = (TcpListener::bind("127.0.0.1:0").unwrap(), Arc::new(Mutex::new(vec![])));
    let (at, noted, chain) = (listener.local_addr().unwrap(), Arc::clone(&asked), Arc::clone(chain));
    thread::spawn(move || {
        let mut stream = listener.accept().unwrap().0;
        let (mut seal, mut open) = link::accept(&mut stream, [1; 32]).unwrap();
        while let Ok(said) = open.receive(&mut stream) {
            let ask = Message::decode(&said).unwrap();
            let answer = match &ask {
                Message::GetRelays => Some(Message::Relays(vec![])),
                ask => peer::served(ask, &chain.chain()),
            };
            let Some(mut answer) = answer else { continue };
            let at = lock(&noted).len();
            lock(&noted).push(ask.encode());
            match out {
                Some((out, true)) if out == at => return,
                Some((out, false)) if out == at => answer = Message::Missing([0; 64]),
                _ => {}
            }
            // One that saw enough has closed the link.
            if seal.send(&mut stream, &answer.encode()).is_err() {
                return;
            }
        }
    });
    (at, asked)
}

#[test]
fn a_check_asks_all_a_wallet_asks_and_a_relay_that_leaves_one_question_out_does_not_pass() {
    use wallet::{Ledger, Viewer};
    let blocks = mine(50);
    let ids: Vec<[u8; 64]> = blocks.iter().map(|block| block.header.id()).collect();
    let ((few, few_at), (all, _)) = (node("asks-few", &blocks[..40]), node("asks-all", &blocks));
    // A wallet that read the first 40 blocks, then pays and reads on.
    let mut ledger = Ledger::new(Viewer::new(&[9; 32], 1));
    reader(few_at).follow(&mut ledger, now, |_, _| [0; 32]).unwrap();
    assert_eq!((few.height(), ledger.end.id), (40, ids[39]));
    let (at, asked) = played(&all, None);
    let mut wallet = reader(at);
    assert_eq!(wallet.behind(&ledger).unwrap(), Some(10));
    wallet.follow(&mut ledger, now, |_, _| [0; 32]).unwrap();
    wallet.notices().unwrap();
    assert_eq!(ledger.end.id, ids[49]);
    let asked = lock(&asked).clone();
    assert_eq!(asked.len(), 2 + 1 + 1 + 10 + 1);

    // A check from the block `from` of this chain, held against `deep`: whether it passed, and what it asked.
    let reads = |from: ([u8; 64], u64), deep: &[[u8; 64]], paying, out| {
        let (at, asked) = played(&all, out);
        let viewer = Viewer::new(&[8; 32], 1);
        let reading = check::Reading { from, deep, paying, by: Instant::now() + Duration::from_secs(60) };
        let passed = check::read(&mut reader(at), viewer, reading, |_, _| [0; 32]).unwrap_or(false);
        let asked = lock(&asked).clone();
        (passed, asked)
    };
    let (from, deep) = ((ids[39], 39), &ids[40..45]);
    assert_eq!(reads(from, deep, true, None), (true, asked.clone()), "a payment's reading, question for question");
    assert_eq!(reads(from, deep, false, None), (true, asked[2..].to_vec()), "and one with no payment");
    // Further behind than a wallet about to pay reads on from, the check asks no more than that wallet does by this
    // link; one that does not pay reads every block.
    let counted = |paying| {
        let (passed, asked) = reads((ids[9], 9), &ids[10..40], paying, None);
        (passed, asked.len())
    };
    assert_eq!(counted(true), (true, 2), "a payment from 40 behind");
    assert_eq!(counted(false), (true, 1 + 1 + 40 + 1), "a reading from 40 behind");
    for paying in [true, false] {
        assert!(!reads((ids[9], 9), &[[9; 64]], paying, None).0, "headers off this relay's chain");
        assert!(!reads(([9; 64], 9), &[], paying, None).0, "headers that do not follow the block asked from");
        assert!(!reads(from, &[&ids[40..], &[[9; 64]]].concat(), paying, None).0, "a chain that ends too soon");
    }
    for out in 0..asked.len() {
        for silent in [true, false] {
            assert!(!reads(from, deep, true, Some((out, silent))).0, "question {out} left out");
        }
    }
}

#[test]
fn a_wallet_with_notes_asks_what_one_with_none_does() {
    use wallet::{Ledger, Viewer};
    let blocks = mine(money::MATURITY + 40);
    let (all, _) = node("asks-alike", &blocks);
    // What the wallet of `seed` asks as it reads the chain, and how many notes it found.
    let reads = |seed: [u8; 32]| {
        let ((at, asked), mut ledger) = (played(&all, None), Ledger::new(Viewer::new(&seed, 1)));
        reader(at).follow(&mut ledger, now, |_, _| [0; 32]).unwrap();
        assert_eq!(ledger.end.height, all.height());
        let asked = lock(&asked).clone();
        (asked, ledger.notes.len())
    };
    // The miner's own seed, and a stranger's.
    let ((with, some), (without, none)) = (reads([9; 32]), reads([8; 32]));
    assert!(some >= 30 && none == 0, "{some} notes and {none}");
    assert_eq!(with, without, "question for question");
}

#[test]
fn a_check_whose_time_is_over_is_judged_by_the_blocks_it_read_if_there_are_any() {
    let blocks = mine(50);
    let ids: Vec<[u8; 64]> = blocks.iter().map(|block| block.header.id()).collect();
    let (all, _) = node("asks-over", &blocks);
    let read = |time: u64, pace: u64| {
        let (at, asked) = played(&all, None);
        let (mut node, viewer) = (reader(at), wallet::Viewer::new(&[8; 32], 1));
        let by = Instant::now() + Duration::from_millis(time);
        let reading = check::Reading { from: (ids[0], 0), deep: &ids[1..], paying: false, by };
        let work = |_: &[u8; 32], _: &[u8]| {
            thread::sleep(Duration::from_millis(pace));
            [0; 32]
        };
        let read = check::read(&mut node, viewer, reading, work).map_err(|e| e.kind());
        let bodies =
            lock(&asked).iter().filter(|ask| matches!(Message::decode(ask), Some(Message::GetBody(_)))).count();
        (read, bodies)
    };
    let (passed, bodies) = read(1_000, 100);
    assert_eq!(passed, Ok(true), "what it read was right");
    assert!(bodies < 49, "and it stopped: {bodies}");
    assert_eq!(read(0, 0).0, Err(ErrorKind::TimedOut), "it read none");
}

/// Where a relay ends a part is where who asks finds it full: the next block never had room, and each one in it had.
#[test]
fn a_relay_ends_a_part_only_before_a_block_that_has_no_room_in_it() {
    let blocks = [mine(40), paying(40, 16)];
    for (name, blocks) in ["ends-short", "ends-long"].into_iter().zip(&blocks) {
        let (node, _) = node(name, blocks);
        let asks: Vec<_> = blocks.iter().map(|block| Message::GetBody(block.header.id())).collect();
        for most in 1..=route::CHUNKS {
            let (mut at, mut cuts) = (0, 0);
            while at < asks.len() {
                let given = node.served(&asks[at..], most);
                at += peer::parted(&given).unwrap().len();
                if let Some(next) = asks.get(at) {
                    let next = node.served(std::slice::from_ref(next), most);
                    assert!(!peer::follows((given.len(), most), &next), "{name}, {most} chunks, block {at}");
                    cuts += 1;
                }
            }
            assert!(cuts > 0 || most > 1, "{name}: no part of one chunk was ended");
        }
    }
}

/// A line to `to` that carries what is sent there as it comes, and `rate` bytes a second back. It takes the answers in
/// as fast as they are given and holds them: in tests a node ends the link of one that is slow to take them (`WRITE`) or
/// says nothing (`HUSHED`) sooner than a wallet judges their rate, on the network long after.
fn slowed(to: SocketAddr, rate: usize) -> SocketAddr {
    use std::io::{Read, Write};
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let at = listener.local_addr().unwrap();
    thread::spawn(move || {
        let (mut near, mut far) = (listener.accept().unwrap().0, TcpStream::connect(to).unwrap());
        let (mut from, mut into) = (near.try_clone().unwrap(), far.try_clone().unwrap());
        thread::spawn(move || std::io::copy(&mut from, &mut into));
        let (taken, held) = std::sync::mpsc::channel();
        thread::spawn(move || {
            let mut some = vec![0; rate / 10];
            while let Ok(read @ 1..) = far.read(&mut some) {
                if taken.send(some[..read].to_vec()).is_err() {
                    return;
                }
            }
        });
        for some in held {
            if near.write_all(&some).is_err() {
                return;
            }
            let [read, rate] = [some.len(), rate].map(|bytes| u32::try_from(bytes).unwrap());
            thread::sleep(Duration::from_secs(1) * read / rate);
        }
    });
    at
}

/// Answers that never stop and never come fast enough: a check fails by them, and one over a poor line does not.
#[test]
fn a_relay_that_trickles_its_answers_fails_and_one_on_a_poor_line_is_read() {
    use wallet::{Ledger, Viewer};
    let blocks = paying(40, 16);
    let ((a, a_at), (b, b_at), (c, _)) =
        (node("trickle-a", &blocks), node("trickle-b", &blocks), node("trickle-c", &blocks));
    joined(&b, a_at, &b, 40);
    joined(&c, b_at, &c, 40);
    until(|| lock(&a.routes).iter().any(|(.., on)| on.len() == 2) && lock(&b.routes).len() == 2);
    let read = |rate, lot| {
        let mut check = drawing(slowed(a_at, rate), lot);
        (check.path, check.once) = (vec![a.hop(), b.hop(), c.hop()], true);
        check.arrives = Some(wallet::arrives);
        let mut ledger = Ledger::new(Viewer::new(&[lot; 32], 1));
        check.follow(&mut ledger, now, |_, _| [0; 32]).map(|_| ledger.end.height).map_err(|e| e.kind())
    };
    assert_eq!(read(20_000, 7), Err(ErrorKind::TimedOut), "a byte every moment, and too few");
    assert_eq!(read(125_000, 8), Ok(40), "1 Mbit/s");
}

/// Two wallets read long blocks at once by the same three relays, each with as many questions on its way as it may
/// have: both read the whole chain, and no relay drops a word.
#[test]
fn a_wallet_that_reads_long_blocks_leaves_room_for_a_second_by_the_same_relays() {
    use wallet::{Ledger, Viewer};
    let blocks = paying(40, 16);
    let ((a, a_at), (b, b_at), (c, _)) =
        (node("beside-a", &blocks), node("beside-b", &blocks), node("beside-c", &blocks));
    joined(&b, a_at, &b, 40);
    joined(&c, b_at, &c, 40);
    until(|| lock(&a.routes).iter().any(|(.., on)| on.len() == 2) && lock(&b.routes).len() == 2);
    let wallets = [7, 8].map(|lot| {
        let mut wallet = drawing(a_at, lot);
        wallet.path = vec![a.hop(), b.hop(), c.hop()];
        thread::spawn(move || {
            let mut ledger = Ledger::new(Viewer::new(&[lot; 32], 1));
            wallet.follow(&mut ledger, now, |_, _| [0; 32]).map(|_| ledger.end.height)
        })
    });
    for wallet in wallets {
        assert_eq!(wallet.join().unwrap().unwrap(), 40);
    }
    for relay in [&a, &b, &c] {
        assert!(relay.dropped().is_empty());
    }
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

    // Both ways silent, by a first relay this test plays: it takes every question, says nothing and keeps the link, as
    // a node does for longer than the wallet waits. With another first relay kept, the wallet does not wait a
    // question's whole minute.
    let silent = || {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let at = listener.local_addr().unwrap();
        thread::spawn(move || {
            let mut stream = listener.accept().unwrap().0;
            let (_seal, mut open) = link::accept(&mut stream, [1; 32]).unwrap();
            while open.receive(&mut stream).is_ok() {}
        });
        at
    };
    let mut wallet = reader(silent());
    wallet.path = vec![keys[0], gone, keys[2]];
    wallet.others = vec![notice(&b, b_at, 1), notice(&c, c_at, 2)];
    wallet.arrives = Some(wallet::arrives);
    wallet.next = true;
    let (mut ledger, started) = (Ledger::new(Viewer::new(&[9; 32], 1)), Instant::now());
    let failed = wallet.follow(&mut ledger, now, |_, _| [0; 32]).unwrap_err();
    assert_eq!((failed.kind(), ledger.end.height), (ErrorKind::TimedOut, 0));
    let took = started.elapsed();
    assert!(took >= Duration::from_secs(13) && took < Duration::from_secs(40), "both were given their time");

    // A relay's check waits no longer than a wallet does before it goes another way, and asks nothing again.
    let mut check = reader(silent());
    (check.path, check.once) = (vec![keys[0], gone, keys[2]], true);
    check.arrives = Some(wallet::arrives);
    let (mut ledger, started) = (Ledger::new(Viewer::new(&[9; 32], 1)), Instant::now());
    let failed = check.follow(&mut ledger, now, |_, _| [0; 32]).unwrap_err();
    let took = started.elapsed();
    assert_eq!(failed.kind(), ErrorKind::TimedOut);
    assert!(took >= Duration::from_secs(3) && took < Duration::from_secs(10), "failed at the wallet's wait: {took:?}");
}

/// A wallet's ledger, and what happens just before it takes the block of the height `at`.
struct Meanwhile<'a> {
    ledger: wallet::Ledger,
    at: u64,
    then: &'a dyn Fn(),
}

impl wallet::Reads for Meanwhile<'_> {
    fn end(&self) -> ([u8; 64], u64) {
        self.ledger.end()
    }

    fn total(&self) -> u128 {
        self.ledger.total()
    }

    fn take(&mut self, block: Block, now: u64, work: Option<&impl Fn(&[u8; 32], &[u8]) -> [u8; 32]>) -> bool {
        if block.header.height == self.at {
            (self.then)();
        }
        self.ledger.take(block, now, work)
    }

    fn chain(&self) -> Option<chain::End> {
        self.ledger.chain()
    }

    fn view(&self) -> zeroize::Zeroizing<Vec<u8>> {
        self.ledger.view()
    }

    fn voters(&self, age: u64) -> Vec<([u8; 32], u64)> {
        self.ledger.voters(age)
    }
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
        assert_eq!(wallet.asset(&[9; 64]).unwrap(), None);
        assert_eq!(wallet.path, keys[..3], "a token no node knows is asked of one last");
        // Near the end of the first question's blocks: the second is asked next.
        let mut ledger = Meanwhile { ledger: Ledger::new(Viewer::new(&[9; 32], 1)), at: 14, then: meanwhile };
        let read = wallet.follow(&mut ledger, now, |_, _| [0; 32]).map(drop).map_err(|e| e.kind());
        (read, ledger.ledger.end.height, wallet.path)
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

/// A notice at `place` for the relay `of`, registered on the chain of `by`.
fn stated(by: &Test, of: &keys::Identity, place: SocketAddr) -> Notice {
    let name = keys::node_name(of.key());
    let bond = lock(&by.forks).state().bonds().iter().find(|(_, bond)| bond.name == name).map(|(at, _)| *at).unwrap();
    let route = route::Keys::new([name; 2].concat().try_into().unwrap(), name).public();
    Notice { key: Box::new(*of.key()), bond, place, route, time: now(), signature: Box::new([0; peer::AM_SIGNATURE]) }
}

#[test]
fn a_relay_its_checkers_guard_does_not_list_failed_and_one_it_lists_was_not_tried() {
    use check::Outcome::{Failed, NotRun};
    let (guard, at, others, _) = locking("listed");
    let dead = "127.0.0.1:1".parse().unwrap();
    let [listed, away] = [0, 1].map(|i| keys::node_name(others[i].key()));
    let (own, other) = (stated(&guard, &guard.identity, at), stated(&guard, &others[0], dead));
    let asked = |held: &[&Notice], name| {
        *lock(&guard.notices) = held.iter().copied().cloned().collect();
        check::listed(&own, name)
    };
    assert_eq!(asked(&[&own, &other], &listed), NotRun, "a wallet finds it");
    assert_eq!(asked(&[&own, &other], &away), Failed, "none does");
    assert_eq!(asked(&[&other], &away), NotRun, "the guard has just started");
    assert_eq!(asked(&vec![&own; peer::RELAYS], &away), NotRun, "there may be more");
    assert_eq!(check::listed(&Notice { place: dead, ..own.clone() }, &away), NotRun, "the guard is away");
}

#[test]
fn a_relay_with_no_notice_here_is_looked_for_at_a_guard() {
    let (a, _, others, _) = locking("unlisted");
    let dead = |of: u8| SocketAddr::from(([127, of, 0, 1], 1));
    *lock(&a.notices) = (0..2).map(|i| stated(&a, &others[usize::from(i)], dead(i))).collect();
    let name = keys::node_name(others[2].key());
    let tried = |kind| {
        let begun = Arc::new(Mutex::new(check::Try { id: [0; 32], helpers: vec![], by: None, ended: None }));
        a.tried(check::Due { name, kind, but: vec![], begun: Arc::clone(&begun) });
        until(|| lock(&begun).ended.is_some());
        let begun = lock(&begun);
        (begun.helpers.len(), begun.ended.unwrap())
    };
    assert_eq!(tried(check::Kind::Question), (1, check::Outcome::NotRun), "by one guard, away here");
    assert_eq!(tried(check::Kind::Public(1)), (0, check::Outcome::NoPath));
    lock(&a.notices).push(stated(&a, &others[2], dead(2)));
    assert_eq!(tried(check::Kind::Question).0, 2, "with its notice here it is asked itself");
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
    let node: Test = Node::open(&dir, false, Machine::here(), work, ok).unwrap();
    let read = lock(&node.guards.1).clone();
    assert_eq!((read.len(), read[0], read[1].0), (2, first[0], [8; 32]));
    assert!(read[1].1 <= now());
    drop(node);
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn a_wrapped_transaction_comes_back_to_the_node_that_handed_it_on() {
    let blocks = mine(2);
    let ((a, a_at), (b, _)) = (node("returns-a", &blocks), node("returns-b", &blocks));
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
    assert!(slowest < WRITE / 3, "a handler waited {slowest:?}, as if for the stuck peer");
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
            full: None,
            seals: vec![],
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
        passing: None,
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
    let pay = Payment {
        coins: &coins,
        public: &[],
        to: &to,
        t_to: vec![],
        fee,
        swap: None,
        save: None,
        bond: None,
        passing: None,
    };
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
    let tip = forks.state().tip();
    assert_eq!(forks.block(&tip).unwrap().txs.len(), usize::from(count));
    // How long a question about it holds the chain: as wallets ask, and with its proofs, which a block merged later is
    // read with for them too.
    for (what, ask) in [("without", Message::GetLight(tip)), ("with", Message::GetBlock(tip))] {
        for _ in 0..3 {
            let time = Instant::now();
            let answer = peer::served(&ask, &forks).unwrap();
            let held = time.elapsed();
            eprintln!("FULL asked for {what} its proofs: the chain held {held:?}, {} bytes", answer.encode().len());
        }
    }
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
    let mut c: Test = Node::open(&dir, false, Machine::here(), work, proof_ok).unwrap();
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
    assert_eq!(super::name(&dir).unwrap(), b.name());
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

/// One node's clock is right, one's four minutes behind, one's five ahead, and a new block comes. The one behind does not
/// take it, stays linked and blames nobody; the one ahead takes it, and dates its next block and its notice by its own
/// clock, so the others do not take that block yet.
#[cfg(feature = "public-test-network")]
#[test]
fn a_node_whose_clock_is_wrong_goes_by_it_and_is_dropped_by_nobody() {
    let time = now();
    let blocks = timed(4, 1, |height| if height == 3 { time } else { dated(height) });
    let (right, at) = node("clock-right", &blocks);
    let off = |name, seconds| made(name, &blocks[..3], |_| true, |node| node.clocked(seconds)).0;
    let (behind, ahead) = (off("clock-behind", -240), off("clock-ahead", 300));
    for node in [&behind, &ahead] {
        let (node, at) = (Arc::clone(node), at.to_string());
        thread::spawn(move || node.connect(&at));
    }
    until(|| ahead.height() == 4 && lock(&right.peers).len() == 2);
    assert!(ahead.mine(&Miner::Shielded(Box::new(MINER.clone())), 1, &ahead.work).unwrap());
    let tip = ahead.chain().state().tip();
    assert!(ahead.chain().header(&tip).unwrap().time >= time + 300, "its block is dated by its own clock");
    ahead.announce("127.0.0.1:1".parse().unwrap(), Some([9; 64]));
    assert!(*lock(&ahead.signed.1) >= time + 300, "and its notice");
    thread::sleep(Duration::from_millis(500));
    assert_eq!([right.height(), behind.height(), ahead.height()], [4, 3, 5]);
    assert_eq!(lock(&right.peers).len(), 2, "both stay linked");
    assert!([right, behind, ahead].iter().all(|node| lock(&node.blamed).is_empty()));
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

/// The start of a sealed message of `len` bytes as it goes over a link, padded: its length alone.
fn announced(len: u32) -> [u8; 4] {
    ((len + 16) | 1 << 31).to_le_bytes()
}

/// How long the node keeps a link on which nothing more is said.
fn kept_for(mut stream: TcpStream, mut open: Open) -> Duration {
    let start = Instant::now();
    while open.receive(&mut stream).is_ok() {}
    start.elapsed()
}

/// With the peers' places full, a link is let in only to say it is a client: until it has, it is one of the few
/// handshakes at once, and has no longer than one, though it send a byte now and then.
#[test]
fn a_link_that_does_not_say_it_is_a_client_holds_a_handshake_s_place_and_no_longer_than_one() {
    let (relay, at) = serving("clients-silent", true);
    let start = Instant::now();
    let mut held: Vec<_> = (0..MEETING_EACH).map(|_| linked(at)).collect();
    // Each has all of its handshake that needs both ends: the node waits for its first word alone.
    thread::sleep(Duration::from_secs(1));
    assert_eq!(lock(&relay.meeting).len(), MEETING_EACH);
    let mut stream = TcpStream::connect(at).unwrap();
    assert!(link::connect(&mut stream, [7; 64]).is_err(), "one more is refused before its handshake");
    let mut slow = held.pop().unwrap().0;
    thread::spawn(move || {
        let word = [&announced(512)[..], &[0; 528]].concat();
        word.iter().all(|byte| {
            thread::sleep(Duration::from_secs(1));
            slow.write_all(&[*byte]).is_ok()
        })
    });
    while !lock(&relay.meeting).is_empty() {
        assert!(start.elapsed() < WAIT + Duration::from_secs(20), "one was kept past its time");
        thread::sleep(Duration::from_millis(50));
    }
    assert!(start.elapsed() >= WAIT / 2, "they were kept for a while");
    assert!(lock(&relay.clients).is_empty());
    let (mut stream, mut seal, _open) = linked(at);
    seal.send(&mut stream, &Message::Client.encode()).unwrap();
    until(|| lock(&relay.clients).len() == 1);
}

/// A client has nothing to say that is longer than the longest packet: one that begins such a message is let go at its
/// length, before the relay holds any of it, be it its first word, its next or one sent with its first.
#[test]
fn a_client_that_begins_a_message_longer_than_any_packet_is_let_go_at_its_length() {
    let long = announced(2 << 20);
    let word = |seal: &mut Seal| {
        let mut word = vec![];
        seal.send(&mut word, &Message::Client.encode()).unwrap();
        word
    };
    let (relay, at) = serving("clients-long", false);
    let (mut stream, mut seal, open) = linked(at);
    stream.write_all(&[&word(&mut seal)[..], &long].concat()).unwrap();
    assert!(kept_for(stream, open) < SILENT / 2, "both at once");
    let (mut stream, mut seal, open) = linked(at);
    stream.write_all(&word(&mut seal)).unwrap();
    until(|| lock(&relay.clients).len() == 1);
    stream.write_all(&long).unwrap();
    assert!(kept_for(stream, open) < SILENT / 2, "one after the other");

    let (relay, at) = serving("clients-longer", true);
    let (mut stream, _seal, open) = linked(at);
    stream.write_all(&long).unwrap();
    assert!(kept_for(stream, open) < WAIT / 2, "as its first word");
    // Let in as a client, its reader knows it for one from the start.
    let (mut stream, mut seal, open) = linked(at);
    stream.write_all(&word(&mut seal)).unwrap();
    until(|| lock(&relay.clients).len() == 1);
    stream.write_all(&long).unwrap();
    assert!(kept_for(stream, open) < SILENT / 2, "let in as a client");
}

/// The memory this program holds, in bytes.
fn memory() -> usize {
    if cfg!(windows) {
        let ask = format!("(Get-Process -Id {}).PrivateMemorySize64", std::process::id());
        let said = std::process::Command::new("powershell").args(["-NoProfile", "-Command", &ask]).output().unwrap();
        return String::from_utf8(said.stdout).unwrap().trim().parse().unwrap();
    }
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    let line = status.lines().find_map(|line| line.strip_prefix("VmRSS:")).unwrap();
    line.trim().trim_end_matches(" kB").parse::<usize>().unwrap() << 10
}

/// The most a client can have a relay hold for its link: the longest message being handled, as many read ahead as may
/// be, the last of them but for its last byte, and answers it does not take. What the system holds for its stream comes
/// beside it.
#[test]
#[ignore = "a measurement: run alone, with --nocapture"]
fn what_a_client_can_have_a_relay_hold() {
    let (relay, at) = serving("clients-memory", false);
    let clients = CLIENTS / 8;
    let before = memory();
    let mut links = vec![];
    for n in 1..=clients {
        let (mut stream, mut seal, open) = linked(at);
        seal.send(&mut stream, &Message::Client.encode()).unwrap();
        until(|| lock(&relay.clients).len() == n);
        links.push((stream, seal, open));
    }
    let idle = memory();
    // The first packet of each is handled no further than this.
    let handled = lock(&relay.packets);
    let packet = Message::Packet(vec![1; route::SIZES[3]]).encode();
    for (stream, seal, _) in &mut links {
        seal.send(stream, &packet).unwrap();
        seal.send(stream, &packet).unwrap();
        let mut last = vec![];
        seal.send(&mut last, &packet).unwrap();
        stream.write_all(&last[..last.len() - 1]).unwrap();
    }
    thread::sleep(Duration::from_secs(2));
    let read = memory();
    let waiting: Vec<_> = lock(&relay.clients).iter().map(|(_, line)| line.clone()).collect();
    let full = || waiting.iter().all(|line| lock(&line.waiting).bytes >= AHEAD);
    let chunk = Message::Back(0, 0, vec![0; route::CHUNK]).encode();
    let start = Instant::now();
    while !full() {
        assert!(start.elapsed() < WRITE, "its streams took all of it");
        for line in &waiting {
            line.put(&chunk);
        }
    }
    let all = memory();
    assert!(full() && lock(&relay.clients).len() == clients, "none was let go before it was measured");
    drop(handled);
    let each = |held: usize| f64::from(u32::try_from(held.saturating_sub(before) / clients / 1_024).unwrap()) / 1_024.0;
    eprintln!(
        "{clients} clients, MiB for each: {:.2} idle, {:.2} with its packets, {:.2} with its answers too",
        each(idle),
        each(read),
        each(all)
    );
}

/// The first block and one on it of `count` payments, with proofs of `size` bytes.
fn filled(count: u8, size: usize) -> Vec<Block> {
    let mut state = State::default();
    let first = next(&state, vec![], dated(0));
    state.apply(&first, &[0; 32], now(), |_| true, &state::Machine::here()).unwrap();
    let paid = |n: u8| Tx {
        nullifiers: vec![[2 * n + 1; 64], [2 * n + 2; 64]],
        proof: vec![n; size],
        // The pool holds nothing yet that could pay one.
        fee: 0,
        ..paying_from(state.tree().root())
    };
    let block = next(&state, (0..count).map(paid).collect(), dated(1));
    vec![first, block]
}

/// What is read from the disk for a peer is counted by its address, whatever part of it is sent: past its megabytes the
/// node has no such block for it, until the minute is over, and its link stays. A small block counts for nothing.
#[test]
fn a_peer_that_has_long_blocks_read_for_it_is_told_after_a_while_that_there_are_none() {
    let proofs: fn(hash::Digest) -> Message = |id| Message::GetProofs(id, vec![0]);
    let light: fn(hash::Digest) -> Message = Message::GetLight;
    let count = 32;
    let size = tx::MAX_PROOF;
    let long = usize::from(count) * size / 1_000_000;
    assert!(long > 0);
    for (name, size, ask, counted) in
        [("small", 1, proofs, false), ("light", size, light, false), ("long", size, proofs, true)]
    {
        let blocks = filled(count, size);
        let (node, at) = node(&format!("reads-{name}"), &blocks);
        let id = blocks[1].header.id();
        let (mut stream, mut seal, mut open) = linked(at);
        let mut answered = || {
            seal.send(&mut stream, &ask(id).encode()).unwrap();
            loop {
                match Message::decode(&open.receive(&mut stream).unwrap()) {
                    Some(Message::Missing(_)) => return false,
                    Some(Message::Proofs(..) | Message::Light(_)) => return true,
                    _ => {}
                }
            }
        };
        let most = 2 * READS as usize / long;
        let had = (0..most).take_while(|_| answered()).count();
        assert_eq!(had < most, counted, "{name}: {had} of {most}");
        assert!(!counted || had * (long + 2) >= READS as usize, "{name}: its megabytes first, not {had}");
        assert_eq!(lock(&node.peers).len(), 1, "the link holds its place");
    }
}

/// Two links of one address that ask at once are answered one after the other, each by what the other had: together no
/// more than one question past its megabytes.
#[test]
fn two_links_of_one_address_have_no_more_read_for_them_than_one() {
    let blocks = filled(32, tx::MAX_PROOF);
    let (_node, at) = node("reads-two", &blocks);
    let ask = Message::GetProofs(blocks[1].header.id(), vec![0]).encode();
    let long = blocks[1].encode().len() / 1_000_000;
    let had = || {
        let (mut stream, mut seal, mut open) = linked(at);
        let mut had = 0;
        loop {
            seal.send(&mut stream, &ask).unwrap();
            loop {
                match Message::decode(&open.receive(&mut stream).unwrap()) {
                    Some(Message::Missing(_)) => return had,
                    Some(Message::Proofs(..)) => break,
                    _ => {}
                }
            }
            had += 1;
            assert!(had <= 2 * READS as usize / long, "nothing holds it back");
        }
    };
    let had: usize =
        thread::scope(|scope| [(); 2].map(|()| scope.spawn(had)).map(|link| link.join().unwrap())).iter().sum();
    assert_eq!(had, READS as usize / long + 1);
}

#[test]
fn a_client_s_longest_packets_are_taken() {
    let (relay, at) = serving("clients-longest", false);
    let (mut stream, mut seal, mut open) = linked(at);
    seal.send(&mut stream, &Message::Client.encode()).unwrap();
    until(|| lock(&relay.clients).len() == 1);
    let packet = || vec![1; route::SIZES[3]];
    assert_eq!(Message::Ask(1, packet()).encode().len(), ASKS);
    for message in [Message::Ask(1, packet()), Message::Packet(packet()), Message::GetRelays] {
        seal.send(&mut stream, &message.encode()).unwrap();
    }
    while !matches!(Message::decode(&open.receive(&mut stream).unwrap()), Some(Message::Relays(_))) {}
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
    relay.send(|_| true, &Message::Tip(mine(1)[0].header.clone().into()).encode());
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
    for _ in 0..=PACKETS {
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

/// An address whose questions are used up, as those of a few wallets that read the whole chain at once are between two
/// relays, still has its payments opened, and none of its questions; one whose packets are used up still reads.
#[test]
fn questions_and_payments_leave_each_other_room() {
    let blocks = mine(3);
    let ((a, a_at), (b, _)) = (node("room-a", &blocks), node("room-b", &blocks));
    joined(&b, a_at, &b, 3);
    let from: SocketAddr = "10.0.0.8:1".parse().unwrap();
    let path = [a.hop(), b.hop()];
    let spent = |list: &Mutex<Vec<(std::net::IpAddr, u64, u32)>>, most| *lock(list) = vec![(from.ip(), now(), most)];
    let count = |list: &Mutex<Vec<(std::net::IpAddr, u64, u32)>>| lock(list)[0].2;
    let tx = payment(&a);
    let stem = Message::Stem(Box::new(Tx::decode(&tx.encode()).unwrap()), mempool::stamp(&tx)).encode();
    let packet = |kind, lot: u8| route::wrap(&path, &[], &stem, kind, || [lot; 32]).unwrap().0;
    until(|| a.next(&path[1].0).is_some());
    spent(&a.questions, QUESTIONS);
    a.routed(from, Message::Ask(1, packet(route::Kind::Ask, 1)));
    assert!(lock(&a.backs).is_empty(), "a question past the count is not handed on");
    a.routed(from, Message::Packet(packet(route::Kind::Packet, 2)));
    until(|| lock(&b.pool).held(&tx.id()).is_some());
    assert_eq!((count(&a.packets), count(&a.questions)), (1, QUESTIONS + 1));
    spent(&a.packets, PACKETS);
    spent(&a.questions, 0);
    a.routed(from, Message::Ask(2, packet(route::Kind::Ask, 3)));
    assert_eq!(lock(&a.backs).len(), 1, "handed on");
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

/// The relays' notices come with the chain's end, and are held by the bonds of the wallet's own view: a second
/// question for them would be one more round trip by three relays before a payment.
#[test]
fn a_wallet_about_to_pay_holds_the_notices_that_came_with_the_chain_s_end() {
    let (a, at, relays, _) = locking("notices-held");
    for (relay, n) in relays.iter().zip(1..) {
        let name = keys::node_name(relay.key());
        let bond = lock(&a.forks).state().bonds().registered().iter().find(|(_, held)| held.name == name).unwrap().0;
        let (key, signature) = (Box::new(*relay.key()), Box::new([0; peer::AM_SIGNATURE]));
        let (place, route) = ("127.0.0.1:1".parse().unwrap(), route::Keys::new([n; 64], name).public());
        let mut notice = Notice { key, bond, place, route, time: now() + 600, signature };
        *notice.signature = relay.notice(&notice.signed(), [1; 32]);
        lock(&a.notices).push(notice);
    }
    let mut ledger = wallet::Ledger::new(wallet::Viewer::new(&[9; 32], 1));
    reader(at).follow(&mut ledger, now, |_, _| [0; 32]).unwrap();
    let mut wallet = reader(at);
    assert_eq!(wallet.behind(&ledger).unwrap(), Some(0));
    let held = |name| wallet.notices.iter().any(|notice| keys::node_name(&notice.key) == name);
    assert!(relays.iter().all(|relay| held(keys::node_name(relay.key()))));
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

/// What a wallet goes by as relays vote ([`wallet::Node::finals`]), by the numbers of these tests.
const NAMED: (u64, u64) = (finals::BACK, finals::FROM - finals::BACK);

/// Four relays that have never voted and a node that is none, not linked yet, on a chain of `finals::FROM` blocks that
/// registers the relays by equal bonds; and what the chain left. Each node has the relays' keys, and a clock at the
/// chain's end, for no votes count on one long past.
fn voting(name: &str) -> (Nodes, State) {
    voting_with(name, [FUNDED; 4], |_, names| money::TRIAL.then(|| Ours::naming(names.iter().copied())))
}

/// As [`voting`], each relay's bond in the block of the height `posted` has for it, if the chain is that long, and each
/// voting with whom `ours` says of its place and the relays' names. It has that, the keys and the clock before the
/// block that begins the first decision, or its votes' turn may come to that without them.
fn voting_with(name: &str, posted: [u64; 4], ours: impl Fn(usize, &[[u8; 32]]) -> Option<Ours>) -> (Nodes, State) {
    voting_by(name, |_| posted.map(|at| (at, 1)), ours)
}

/// As [`voting_with`], each relay's bond so many times the least one as `posted` has beside its height, for these names.
fn voting_by(
    name: &str,
    posted: impl Fn(&[[u8; 32]]) -> [(u64, u64); 4],
    ours: impl Fn(usize, &[[u8; 32]]) -> Option<Ours>,
) -> (Nodes, State) {
    let make = |at: u8| {
        let place = Some("127.0.0.1:1".parse().unwrap());
        let relay = |node: Test| if at < 4 { node.relaying(place) } else { node };
        made(&format!("{name}-{at}"), &[], |_| true, relay)
    };
    let nodes: Vec<_> = (0..5).map(make).collect();
    let keys: Vec<_> = nodes[..4].iter().map(|(relay, _)| *relay.identity.key()).collect();
    let names: Vec<_> = keys.iter().map(keys::node_name).collect();
    let posted = posted(&names);
    let mut state = State::default();
    while state.height() < finals::FROM {
        if state.height() == finals::FROM - 1 {
            for (at, (node, _)) in nodes.iter().enumerate() {
                lock(&node.known).extend(names.iter().copied().zip(keys.iter().copied().map(Box::new)));
                *lock(&node.ours) = ours(at, &names);
                node.set.store(dated(finals::FROM + 30), Relaxed);
            }
        }
        let due = (10..).step_by(2).zip(&nodes).zip(posted).filter(|(_, (at, _))| *at == state.height());
        let posts = due.map(|((n, (relay, _)), (_, times))| bonding_by(&state, &relay.identity, n, times)).collect();
        grows(&mut state, posts, &nodes);
    }
    assert_eq!(state.bonded().len(), posted.iter().filter(|(at, _)| *at < finals::FROM).count());
    (nodes, state)
}

/// The posting of the bond of `relay` in the next block of the chain that left `state`, out of the notes of the
/// nullifiers `n` and one more.
fn bonding(state: &State, relay: &keys::Identity, n: u8) -> Tx {
    bonding_by(state, relay, n, 1)
}

/// As [`bonding`], of a bond so many `times` the least one.
fn bonding_by(state: &State, relay: &keys::Identity, n: u8, times: u64) -> Tx {
    let (tx, owner) = (paying_from(state.tree().root()), keys::transparent(&[4; 32], 0));
    let tx = Tx { nullifiers: vec![[n; 64], [n + 1; 64]], ..tx };
    let claim = tx::Claim::new(relay, &keys::t_address(&owner), UNTIL, [1; 32]);
    posted_by(tx, claim, &owner, times * money::BOND)
}

/// Puts the next block, with `txs`, on the chain that left `state` and gives it to each of `nodes`.
fn grows(state: &mut State, txs: Vec<Tx>, nodes: &[(Arc<Test>, SocketAddr)]) -> Block {
    let b = next(state, txs, dated(state.height()));
    state.apply(&b, &[0; 32], now(), |_| true, &state::Machine::here()).unwrap();
    for (node, _) in nodes {
        lock(&node.forks).add(&b, |_, _| [0; 32], now(), |_| true).unwrap();
    }
    b
}

/// The height of the last block a node knows that votes made final.
fn last(node: &Test) -> Option<u64> {
    lock(&node.forks).last().filter(|last| !last.proof.is_empty()).map(|last| last.at.0)
}

#[test]
fn relays_make_each_block_with_one_on_it_final_and_every_node_learns_it() {
    let (nodes, mut state) = voting("finals");
    let links = |from: usize, to: usize| {
        let (from, to) = (nodes[from].0.clone(), nodes[to].1);
        thread::spawn(move || from.connect(&to.to_string()));
    };
    // Two of four, half the coins: blocks go on and none is final.
    links(0, 1);
    until(|| lock(&nodes[0].0.voting).len() == 1);
    grows(&mut state, vec![], &nodes);
    grows(&mut state, vec![], &nodes);
    thread::sleep(Duration::from_secs(2));
    assert!(nodes.iter().all(|(node, _)| last(node).is_none()));
    assert!(nodes[0].0.votes().is_none_or(|(_, last)| last == 0));
    // With a third three quarters: what was undecided is final, a node on, though it began rounds later.
    links(1, 2);
    let top = state.height() - 2;
    until(|| nodes[..3].iter().all(|(node, _)| last(node) == Some(top)));
    // One that was away and one that is no relay are linked behind it and come to the same.
    links(2, 3);
    links(3, 4);
    until(|| nodes.iter().all(|(node, _)| last(node) == Some(top)));
    // From here each block is final once another stands on it, on every node.
    for _ in 0..3 {
        let tip = grows(&mut state, vec![], &nodes).header;
        until(|| {
            nodes
                .iter()
                .all(|(node, _)| lock(&node.forks).last().map(|last| last.at) == Some((tip.height - 1, tip.prev)))
        });
    }
    let top = state.height() - 2;
    assert!(nodes[0].0.votes().is_some_and(|(voted, last)| voted <= last && last == top));
    assert_eq!(nodes[4].0.votes(), None, "no relay, no vote");
    assert!(nodes.iter().all(|(node, _)| lock(&node.wrongs).is_empty()), "no honest relay signs twice");
    // A miner names the newest final block, from the height a header may, and every node takes its block.
    let (named, id) = lock(&nodes[4].0.forks).last().unwrap().at;
    assert_eq!(named, state.height() - 2);
    assert!(nodes[4].0.mine(&Miner::Shielded(Box::new(MINER.clone())), 1, nodes[4].0.work).unwrap());
    let top = state.height();
    until(|| nodes.iter().all(|(node, _)| node.height() == top + 1 && last(node) == Some(top - 1)));
    let mined = lock(&nodes[0].0.forks);
    let header = mined.header(&mined.state().tip()).unwrap();
    assert_eq!(header.last, if header.height < money::VOTES_FROM { [0; 64] } else { id });
}

#[test]
fn a_relay_that_votes_twice_is_shown_by_whoever_hears_it_and_its_bond_is_cut_in_the_next_block_mined() {
    let (nodes, state) = voting("finals-twice");
    let ((node, at), (liar, _)) = (&nodes[4], &nodes[1]);
    let (mut stream, mut seal, _) = hears(*at, peer::PROTOCOL, 32);
    until(|| lock(&node.voting).len() == 1);
    let named = finals::FROM - 10;
    let after = (named, lock(&node.forks).at(usize::try_from(named).unwrap()).unwrap());
    let relay = keys::node_name(liar.identity.key());
    for block in [[1; 64], [2; 64]] {
        let message = finality::Message { round: 0, said: finality::Said::Second(Some(block)) };
        let signature = Box::new(liar.identity.vote(&coinbase::wrong::voted(&after, message), [5; 32]));
        let vote = peer::Vote { relay, after, message, signature };
        seal.send(&mut stream, &Message::Vote(Box::new(vote)).encode()).unwrap();
    }
    until(|| lock(&node.wrongs).len() == 1);
    let held = |state: &State| state.bonded().iter().find(|(name, _)| *name == relay).map(|(_, coins)| *coins);
    let before = held(&state);
    assert!(before.is_some() && lock(&node.peers).len() == 1, "who brings the two is not blamed");
    assert!(node.mine(&Miner::Shielded(Box::new(MINER.clone())), 1, node.work).unwrap());
    let forks = lock(&node.forks);
    let block = forks.block(&forks.state().tip()).unwrap();
    if block.header.height < money::VOTES_FROM {
        // Here the node votes for its tests alone: to the chain relays do not vote yet, so the two are in no block.
        assert!(block.wrongs.is_empty() && held(forks.state()) == before);
        return;
    }
    assert!(block.wrongs.len() == 1 && block.wrongs[0].name() == relay);
    assert!(held(forks.state()) < before, "a part of the bond, and the name with it");
}

/// Nodes, each with where it listens.
type Nodes = Vec<(Arc<Test>, SocketAddr)>;

/// The nodes of [`voting`], the last on a chain of four blocks more; and beside it two blocks of another, none of
/// them given to a node, what each chain left, and the proof that the first of the two is final.
fn split(name: &str) -> (Nodes, State, State, Vec<Block>, peer::Final) {
    let (nodes, mut ours) = voting(name);
    let mut theirs = ours.clone();
    let blocks: Vec<Block> = (0..2)
        .map(|_| {
            let b = next(&theirs, vec![], dated(theirs.height()) + 1);
            theirs.apply(&b, &[0; 32], now(), |_| true, &state::Machine::here()).unwrap();
            b
        })
        .collect();
    let named = finals::FROM - 10;
    let after = (named, lock(&nodes[4].0.forks).at(usize::try_from(named).unwrap()).unwrap());
    let mut proof = peer::Final { after, block: blocks[0].header.id(), round: 0, votes: vec![] };
    let signed = proof.signed();
    let vote = |(relay, _): &(Arc<Test>, SocketAddr)| {
        (keys::node_name(relay.identity.key()), Box::new(relay.identity.vote(&signed, [3; 32])))
    };
    proof.votes = nodes[..3].iter().map(vote).collect();
    proof.votes.sort_by_key(|(name, _)| *name);
    for _ in 0..4 {
        grows(&mut ours, vec![], &nodes[4..]);
    }
    (nodes, ours, theirs, blocks, proof)
}

#[test]
fn a_node_on_a_heavier_chain_changes_over_by_a_final_blocks_proof_and_a_forged_one_ends_the_link() {
    let (nodes, mut ours, theirs, blocks, proof) = split("finals-over");
    let (node, at) = &nodes[4];
    for b in &blocks {
        assert_eq!(lock(&node.forks).add(b, |_, _| [0; 32], now(), |_| true), Ok(false));
    }
    let (mut stream, mut seal, heard) = hears(*at, peer::PROTOCOL, 31);
    until(|| lock(&node.voting).len() == 1);
    seal.send(&mut stream, &Message::Final(Box::new(proof.clone())).encode()).unwrap();
    until(|| last(node) == Some(finals::FROM));
    assert_eq!(lock(&node.forks).state().tip(), theirs.tip(), "the chain through it, though it has less work");
    let told = |of: fn(&Message) -> bool| lock(&heard).iter().any(of);
    until(|| told(|message| matches!(message, Message::Tip(_))));
    until(|| told(|message| matches!(message, Message::GetFinal(_))));
    grows(&mut ours, vec![], &nodes[4..]);
    assert_eq!(lock(&node.forks).state().tip(), theirs.tip(), "and it is not left again");
    // Who asks is given the proof; one with a signature that is not its relay's is no honest node's.
    seal.send(&mut stream, &Message::GetFinal(proof.after.1).encode()).unwrap();
    until(|| lock(&heard).iter().any(|message| matches!(message, Message::Final(given) if **given == proof)));
    let mut forged =
        proven(node, finals::FROM + 1, &nodes[..3].iter().map(|(relay, _)| &relay.identity).collect::<Vec<_>>());
    forged.votes[2].1[9] ^= 1;
    seal.send(&mut stream, &Message::Final(Box::new(forged)).encode()).unwrap();
    until(|| lock(&node.peers).is_empty());
}

/// Red if a relay keeps its own chain, and votes no more, for a block above the final one that breaks a rule.
#[test]
fn a_relay_takes_a_final_block_though_one_above_it_breaks_a_rule_and_votes_on() {
    let (nodes, _, mut theirs, blocks, proof) = split("finals-above");
    let (node, away) = (&nodes[3].0, lock(&nodes[4].0.forks));
    for height in finals::FROM..finals::FROM + 4 {
        let b = away.block(&away.at(usize::try_from(height).unwrap()).unwrap()).unwrap();
        assert_eq!(lock(&node.forks).add(&b, |_, _| [0; 32], now(), |_| true), Ok(true));
    }
    let mut bad = Block::decode(&blocks[1].encode()).unwrap();
    bad.header.state = [1; 64];
    for b in [&blocks[0], &bad] {
        assert_eq!(lock(&node.forks).add(b, |_, _| [0; 32], now(), |_| true), Ok(false));
    }
    node.proves(&proof, nodes[0].1).unwrap();
    assert!(last(node) == Some(finals::FROM) && lock(&node.forks).state().tip() == proof.block);
    assert_eq!(*lock(&node.unmarked), None, "it does not keep to its own chain");
    assert_eq!(lock(&node.forks).add(&blocks[1], |_, _| [0; 32], now(), |_| true), Ok(true));
    grows(&mut theirs, vec![], &nodes[3..4]);
    let name = keys::node_name(node.identity.key());
    until(|| lock(&node.votes).of(&name).is_some_and(|vote| vote.after == (finals::FROM, proof.block)));
}

/// Not on the 5-second network, whose votes count no longer after that many blocks.
#[cfg(not(feature = "test-network"))]
#[test]
fn a_node_whose_chain_the_relays_left_too_far_back_stays_on_it_and_says_so() {
    let (nodes, mut ours, _, blocks, proof) = split("finals-deep");
    let node = &nodes[4].0;
    for b in &blocks {
        assert_eq!(lock(&node.forks).add(b, |_, _| [0; 32], now(), |_| true), Ok(false));
    }
    while ours.height() <= finals::FROM + forks::DEEPEST {
        grows(&mut ours, vec![], &nodes[4..]);
    }
    node.proves(&proof, nodes[0].1).unwrap();
    assert!(last(node).is_none() && lock(&node.forks).state().tip() == ours.tip());
    assert_eq!(*lock(&node.unmarked), Some(proof.block), "and it is said");
    let gone = lock(&node.forks).against(&proof.block);
    assert_eq!(gone, Some(forks::DEEPEST + 1));
    let said = finals::stays(&proof.block, gone, &Ok(forks::Finished::Deep));
    assert!(said.contains("the last 289 blocks") && said.contains(&hex(&proof.block)), "{said}");
    // The page it names says what to do.
    let page = said.split('"').nth(1).unwrap();
    assert!(include_str!("../../../docs/running.md").contains(&format!("## {page}")));
    assert!(node.holds_back(&lock(&node.forks)), "and no peer is asked for the way to a later one");
}

#[test]
fn two_nodes_with_a_final_block_each_after_the_same_one_both_come_to_hold_the_two_proofs_and_show_who_signed_both() {
    let (nodes, _, _, blocks, theirs) = split("finals-two");
    let ((one, _), (other, at)) = (&nodes[3], &nodes[4]);
    for b in &blocks {
        lock(&one.forks).add(b, |_, _| [0; 32], now(), |_| true).unwrap();
    }
    let block = lock(&other.forks).at(usize::try_from(finals::FROM).unwrap()).unwrap();
    let mut ours = peer::Final { after: theirs.after, block, round: 0, votes: vec![] };
    let signed = ours.signed();
    let vote = |(relay, _): &(Arc<Test>, SocketAddr)| {
        (keys::node_name(relay.identity.key()), Box::new(relay.identity.vote(&signed, [3; 32])))
    };
    ours.votes = nodes[1..4].iter().map(vote).collect();
    ours.votes.sort_by_key(|(name, _)| *name);
    one.proves(&theirs, nodes[0].1).unwrap();
    other.proves(&ours, nodes[0].1).unwrap();
    assert!(last(one) == Some(finals::FROM) && last(other) == Some(finals::FROM));
    let (from, to) = (one.clone(), *at);
    thread::spawn(move || from.connect(&to.to_string()));
    until(|| [one, other].iter().all(|node| lock(&node.votes).split().is_some() && lock(&node.wrongs).len() == 2));
    assert_eq!(lock(&one.votes).split(), Some(&[theirs.clone(), ours.clone()]));
    assert_eq!(lock(&other.votes).split(), Some(&[ours, theirs.clone()]), "its own first");
    let twice: std::collections::BTreeSet<_> =
        nodes[1..3].iter().map(|(relay, _)| keys::node_name(relay.identity.key())).collect();
    for node in [one, other] {
        assert_eq!(
            lock(&node.wrongs).iter().map(coinbase::wrong::Wrong::name).collect::<std::collections::BTreeSet<_>>(),
            twice
        );
    }
    assert_eq!(lock(&other.forks).at(usize::try_from(finals::FROM).unwrap()), Some(block), "each keeps to its own");
    assert_eq!(lock(&one.forks).at(usize::try_from(finals::FROM).unwrap()), Some(theirs.block));
}

#[test]
fn two_nodes_cut_apart_that_each_made_more_blocks_final_come_to_hold_the_two_proofs_where_they_parted() {
    let (nodes, _, _, blocks, theirs) = split("finals-cut");
    let ((one, _), (other, at)) = (&nodes[3], &nodes[4]);
    for b in &blocks {
        lock(&one.forks).add(b, |_, _| [0; 32], now(), |_| true).unwrap();
    }
    let relays: Vec<_> = nodes[..4].iter().map(|(node, _)| &node.identity).collect();
    // Of the decision where they part, after the same block, and of the next, each side's after its own.
    let mut ours = proven(other, finals::FROM, &relays[1..]);
    ours.after = theirs.after;
    let signed = ours.signed();
    for (name, signature) in &mut ours.votes {
        let relay = relays.iter().find(|relay| keys::node_name(relay.key()) == *name).unwrap();
        **signature = relay.vote(&signed, [3; 32]);
    }
    one.proves(&theirs, nodes[0].1).unwrap();
    one.proves(&proven(one, finals::FROM + 1, &relays[..3]), nodes[0].1).unwrap();
    other.proves(&ours, nodes[0].1).unwrap();
    other.proves(&proven(other, finals::FROM + 1, &relays[1..]), nodes[0].1).unwrap();
    assert!(last(one) == Some(finals::FROM + 1) && last(other) == Some(finals::FROM + 1));
    let (from, to) = (one.clone(), *at);
    thread::spawn(move || from.connect(&to.to_string()));
    until(|| [one, other].iter().all(|node| lock(&node.votes).split().is_some() && lock(&node.wrongs).len() == 2));
    assert_eq!(lock(&one.votes).split(), Some(&[theirs.clone(), ours.clone()]));
    assert_eq!(lock(&other.votes).split(), Some(&[ours, theirs]));
    // One walk for a machine, whatever port it comes from, and none begun again once the link is closed.
    let newest = proven(other, finals::FROM + 1, &relays[1..]);
    let asks = |from: &str| one.parts(&lock(&one.forks), &newest, from.parse().unwrap());
    assert_eq!([asks("127.0.0.1:1"), asks("1.2.3.4:1"), asks("1.2.3.4:2")], [None, Some(newest.after.1), None]);
}

/// A node that starts with a last final block later than its file of proofs shows a peer that block's proof, not the
/// last of the file.
#[test]
fn a_node_that_starts_shows_the_proof_of_its_last_final_block() {
    let (nodes, _, _, blocks, theirs) = split("finals-shown");
    let (node, at) = &nodes[4];
    for b in &blocks {
        lock(&node.forks).add(b, |_, _| [0; 32], now(), |_| true).unwrap();
    }
    let relays: Vec<_> = nodes[..3].iter().map(|(node, _)| &node.identity).collect();
    node.proves(&theirs, nodes[0].1).unwrap();
    let newest = proven(node, finals::FROM + 1, &relays);
    node.proves(&newest, nodes[0].1).unwrap();
    until(|| last(node) == Some(finals::FROM + 1));
    let dir = std::env::temp_dir().join(format!("coin-node-{}-finals-shown-4", std::process::id()));
    {
        let (mut forks, mut votes) = (lock(&node.forks), lock(&node.votes));
        let _ = std::fs::remove_file(dir.join("finals").join(newest.after.0.to_string()));
        let zero = forks.at(0).unwrap();
        assert_eq!(votes::Voting::open(&dir, zero, 0).newest(), Some(&theirs), "the file's last");
        *votes = finals::voting(&dir, &mut forks, zero);
    }
    let (_stream, _seal, heard) = hears(*at, peer::PROTOCOL, 31);
    let shown =
        || lock(&heard).iter().find_map(|m| if let Message::Final(proof) = m { Some(proof.clone()) } else { None });
    until(|| shown().is_some());
    assert_eq!(*shown().unwrap(), newest);
}

#[test]
fn an_ipv6_peer_is_blamed_with_all_the_addresses_one_machine_has() {
    let [one, same, other] =
        ["2001:db8:1:2::3", "2001:db8:1:2:ffff::4", "2001:db8:1:3::3"].map(|ip| peers::host(ip.parse().unwrap()));
    assert!(one == same && one != other);
    let [v4, mapped, next] = ["1.2.3.4", "::ffff:1.2.3.4", "1.2.3.5"].map(|ip| peers::host(ip.parse().unwrap()));
    assert!(v4 == mapped && v4 != next);
}

/// The proof that the block at `height` is final after the one before it, signed by `relays`.
fn proven(node: &Test, height: u64, relays: &[&keys::Identity]) -> peer::Final {
    let at = |height: u64| lock(&node.forks).at(usize::try_from(height).unwrap()).unwrap();
    let mut proof = peer::Final { after: (height - 1, at(height - 1)), block: at(height), round: 0, votes: vec![] };
    let signed = proof.signed();
    let vote = |relay: &&keys::Identity| (keys::node_name(relay.key()), Box::new(relay.vote(&signed, [3; 32])));
    proof.votes = relays.iter().map(vote).collect();
    proof.votes.sort_by_key(|(name, _)| *name);
    proof
}

/// A node that was away takes the newest final block at once by the word of relays it knows. Of others, who may be
/// bonded only on a chain made for it, it takes none, though they have more than two thirds there.
#[test]
fn a_node_behind_leaves_decisions_out_only_by_relays_it_knows() {
    let (nodes, mut state) = voting("finals-behind");
    let ((node, _), from) = (&nodes[4], "127.0.0.1:1".parse().unwrap());
    let bonds = FUNDED;
    let voters = |height: u64| {
        let forks = lock(&node.forks);
        forks.voters(&forks.at(usize::try_from(height).unwrap()).unwrap(), 10).unwrap().len()
    };
    assert_eq!([bonds, bonds + 9, bonds + 10].map(voters), [0, 0, 4], "a bond counts once it has stood ten blocks");

    let strangers: Vec<_> = (0..9).map(|seed| keys::Identity::new([100 + seed; 32])).collect();
    lock(&node.known).extend(strangers.iter().map(|one| (keys::node_name(one.key()), Box::new(*one.key()))));
    let posts = (100..).step_by(2).zip(&strangers).map(|(n, relay)| bonding(&state, relay, n)).collect();
    grows(&mut state, posts, &nodes[4..]);
    for _ in 0..13 {
        grows(&mut state, vec![], &nodes[4..]);
    }
    let known: Vec<&keys::Identity> = nodes[..3].iter().map(|(relay, _)| &relay.identity).collect();
    let (all, top) = (strangers.iter().collect::<Vec<_>>(), state.height() - 1);
    node.proves(&proven(node, top - 1, &all), from).unwrap();
    assert_eq!(last(node), None, "nine strangers of thirteen");
    node.proves(&proven(node, top - 1, &known), from).unwrap();
    assert_eq!(last(node), None, "three of thirteen");
    node.proves(&proven(node, top - 1, &[&all[..], &known].concat()), from).unwrap();
    assert_eq!(last(node), Some(top - 1));
    node.proves(&proven(node, top, &all), from).unwrap();
    assert_eq!(last(node), Some(top), "they are known to it now");
}

/// A relay with no file of votes and a clock that is behind: a peer shows it a block and the one on it, both too far
/// ahead, and once its clock lets the first in another peer brings that one alone. It is not new, whoever brings it.
#[test]
fn a_block_brought_alone_is_not_new_to_a_relay_that_was_shown_one_on_it() {
    let blocks = mine(12);
    let (relay, _) = made(
        "finals-alone",
        &blocks[..10],
        |_| true,
        |node| {
            node.votes.lock().unwrap().forgets();
            node.relaying(Some("127.0.0.1:1".parse().unwrap()))
        },
    );
    let (honest, other) = ("127.0.0.1:1".parse().unwrap(), "127.0.0.1:2".parse().unwrap());
    let headers = Message::Headers(blocks[10..].iter().map(|block| block.header.clone()).collect());
    let clock = |seconds: u64| relay.set.store(seconds, Relaxed);
    let bar = || lock(&relay.votes).bar();
    // By this clock both are refused.
    clock(blocks[10].header.time - chain::FUTURE_LIMIT - 1);
    let (mut peer, _) = peer::Peer::new(&lock(&relay.forks));
    relay.heard(honest, &mut peer, &headers.encode()).unwrap();
    let before = bar();
    // One second later the first may come, and comes alone.
    clock(blocks[10].header.time - chain::FUTURE_LIMIT);
    let (mut liar, _) = peer::Peer::new(&lock(&relay.forks));
    relay.heard(other, &mut liar, &Message::Headers(vec![blocks[10].header.clone()]).encode()).unwrap();
    assert_eq!(bar(), before, "shown and not taken yet");
    relay
        .heard(other, &mut liar, &Message::Block(Block::decode(&blocks[10].encode()).unwrap().into()).encode())
        .unwrap();
    assert_eq!(relay.height(), 11);
    assert!(bar() > blocks[10].header.time, "no decision it names is one to vote in");
}

/// Two of four relays, so that nothing is final and no vote rests on another: the first starts again with an old copy of
/// its file, and the other sends it what it signed.
#[test]
fn a_relay_that_starts_with_an_old_copy_of_its_votes_is_sent_its_own_by_a_peer() {
    let (nodes, mut state) = voting("finals-copy");
    let ((relay, _), (peer, at)) = (&nodes[0], &nodes[1]);
    let (from, at) = (relay.clone(), at.to_string());
    thread::spawn(move || from.connect(&at));
    let name = keys::node_name(relay.identity.key());
    // A block to vote on, and one on it.
    grows(&mut state, vec![], &nodes);
    grows(&mut state, vec![], &nodes);
    until(|| lock(&peer.votes).of(&name).is_some());
    let dir = std::env::temp_dir().join(format!("coin-node-{}-finals-copy-0", std::process::id()));
    let zero = lock(&relay.forks).at(0).unwrap();
    {
        let mut votes = lock(&relay.votes);
        votes::never(&dir, &zero).unwrap();
        *votes = votes::Voting::open(&dir, zero, 0);
        assert!(votes.relays(name, |vote| Some(relay.identity.vote(vote, [7; 32]))));
        votes.caught_up(0);
    }
    lock(&peer.voting).iter_mut().for_each(|(_, greeted)| *greeted = false);
    until(|| lock(&relay.votes).unsure());
    assert!(!dir.join("votes").exists() && dir.join("votes.old").exists());
}

/// Has the first three of `nodes`, relays with coins enough, come to the first decision, linked in a row.
fn meets(nodes: &[(Arc<Test>, SocketAddr)], state: &mut State) {
    for (from, to) in [(1, 0), (2, 1)] {
        let (from, to) = (nodes[from].0.clone(), nodes[to].1.to_string());
        thread::spawn(move || from.connect(&to));
    }
    until(|| lock(&nodes[1].0.voting).len() == 2);
    grows(state, vec![], nodes);
    grows(state, vec![], nodes);
    until(|| nodes[..3].iter().all(|(node, _)| lock(&node.votes).after().0 == finals::FROM - finals::BACK));
}

/// Has a while pass in which each of the relays among `nodes` signs nothing.
#[track_caller]
fn silent(nodes: &[(Arc<Test>, SocketAddr)]) {
    thread::sleep(Duration::from_secs(3));
    let signed = |(node, _): &(Arc<Test>, SocketAddr)| {
        let (votes, mut relays) = (lock(&node.votes), nodes[..4].iter());
        relays.any(|(relay, _)| votes.of(&keys::node_name(relay.identity.key())).is_some()) || votes.voted().is_some()
    };
    assert!(!nodes[..4].iter().any(signed) && nodes.iter().all(|(node, _)| last(node).is_none()));
}

/// Has the relays among `nodes`, those of the test `name`, start again from their folders, now with a file that names
/// them all: the chain with who votes next, and the votes.
fn with_names(nodes: &[(Arc<Test>, SocketAddr)], name: &str) {
    for (at, (node, _)) in nodes[..4].iter().enumerate() {
        let names = nodes[..4].iter().map(|(relay, _)| keys::node_name(relay.identity.key()));
        *lock(&node.ours) = Some(Ours::naming(names));
        let dir = std::env::temp_dir().join(format!("coin-node-{}-{name}-{at}", std::process::id()));
        let mut forks = lock(&node.forks);
        *forks = Forks::open(&dir, false, Machine::here().into(), |_| true).unwrap();
        let mut votes = lock(&node.votes);
        *votes = votes::Voting::open(&dir, forks.at(0).unwrap(), 0);
        let name = keys::node_name(node.identity.key());
        assert!(votes.relays(name, |vote| Some(node.identity.vote(vote, [7; 32]))));
        votes.caught_up(0);
    }
}

/// Three of four relays, with coins enough, whose files do not name the fourth; then they do, and each starts again.
#[test]
fn relays_sign_nothing_beside_one_that_their_files_do_not_name_and_end_that_decision_once_they_do() {
    let (nodes, mut state) =
        voting_with("finals-ours", [FUNDED; 4], |_, names| Some(Ours::naming(names[..3].iter().copied())));
    meets(&nodes, &mut state);
    silent(&nodes);
    with_names(&nodes, "finals-ours");
    until(|| nodes[..3].iter().all(|(node, _)| last(node) >= Some(finals::FROM)));
}

/// Four relays that have never voted, linked if they are to be, in the order they propose: the first is one the files
/// of the others leave out, whose coins change no count of theirs. And what their chain left.
fn stranger(name: &str, linked: bool) -> (Nodes, State) {
    let first = |names: &[[u8; 32]]| *names.iter().min().unwrap();
    let posted = |names: &[[u8; 32]]| {
        // Its one bond beside the five, five and one of the others.
        let place = |at: usize| names.iter().filter(|name| **name < names[at]).count();
        std::array::from_fn(|at| (FUNDED, [1, 5, 5, 1][place(at)]))
    };
    let ours = |at: usize, names: &[[u8; 32]]| {
        let others = names.iter().copied().filter(|name| *name != first(names));
        Some(if names.get(at) == Some(&first(names)) { Ours::naming([names[at]]) } else { Ours::naming(others) })
    };
    let (mut nodes, mut state) = voting_by(name, posted, ours);
    if linked {
        for (from, to) in [(1, 0), (2, 1), (3, 2)] {
            let (from, to) = (nodes[from].0.clone(), nodes[to].1.to_string());
            thread::spawn(move || from.connect(&to));
        }
        until(|| nodes[1..3].iter().all(|(node, _)| lock(&node.voting).len() == 2));
    }
    grows(&mut state, vec![], &nodes);
    grows(&mut state, vec![], &nodes);
    nodes[..4].sort_by_key(|(node, _)| keys::node_name(node.identity.key()));
    until(|| nodes[..4].iter().all(|(node, _)| lock(&node.votes).after().0 == finals::FROM - finals::BACK));
    let turn = lock(&nodes[1].0.votes).turn(0);
    assert_eq!(turn, Some(keys::node_name(nodes[0].0.identity.key())));
    (nodes, state)
}

/// What `relay` says in a `round` of the decision after the block `after`.
fn vote_of(relay: &keys::Identity, after: (u64, hash::Digest), round: u32, said: finality::Said) -> peer::Vote {
    let message = finality::Message { round, said };
    let signature = Box::new(relay.vote(&coinbase::wrong::voted(&after, message), [5; 32]));
    peer::Vote { relay: keys::node_name(relay.key()), after, message, signature }
}

/// The relay that the others' files leave out proposes one block to one of them and another to the next, in the round
/// that is its. None gives either a vote in it, the next that proposes is one of theirs, and its block is final. The
/// votes of the one left out are heard, and two against each other shown.
#[test]
fn relays_pass_by_the_turn_of_one_beside_them_and_the_next_of_theirs_proposes_what_is_final() {
    let (nodes, mut state) = stranger("finals-beside", true);
    until(|| nodes[1..].iter().take(3).all(|(node, _)| last(node) == Some(finals::FROM)));
    let after = lock(&nodes[1].0.forks).last().unwrap().at;
    let next = lock(&nodes[1].0.forks).at(usize::try_from(after.0 + 1).unwrap()).unwrap();
    until(|| nodes[1..4].iter().all(|(node, _)| lock(&node.votes).after() == after));
    let other = &nodes[0].0.identity;
    let mut lines = [1, 2].map(|at: usize| hears(nodes[at].1, peer::PROTOCOL, 32 + u8::try_from(at).unwrap()));
    until(|| nodes[1..3].iter().all(|(node, _)| lock(&node.voting).len() >= 2));
    let mut says = |line: usize, said| {
        let vote = Message::Vote(Box::new(vote_of(other, after, 0, said)));
        let (stream, seal, _) = &mut lines[line];
        seal.send(stream, &vote.encode()).unwrap();
    };
    // The one is what they would vote for themselves once a block stands on it.
    for (line, block) in [(0, next), (1, [2; 64])] {
        says(line, finality::Said::Proposal(block, None));
        says(line, finality::Said::First(Some(block), None));
    }
    let relay = keys::node_name(other.key());
    until(|| nodes[1..4].iter().all(|(node, _)| lock(&node.wrongs).iter().any(|wrong| wrong.name() == relay)));
    assert!(nodes[1..4].iter().all(|(node, _)| lock(&node.votes).proposals().next().is_none()));
    grows(&mut state, vec![], &nodes);
    until(|| nodes[1..4].iter().all(|(node, _)| last(node) == Some(after.0 + 1)));
    let heard = lines.iter().flat_map(|(_, _, heard)| std::mem::take(&mut *lock(heard)));
    let first = |message: Message| match message {
        Message::Vote(vote) if vote.after == after && vote.message.round == 0 && vote.relay != relay => {
            assert!(!matches!(vote.message.said, finality::Said::Proposal(..)), "it was not their turn");
            Some(vote.message.said.block())
        }
        _ => None,
    };
    assert!(heard.filter_map(first).all(|block| block.is_none()), "none gave a vote in the round that was not theirs");
    for (node, _) in &nodes[1..4] {
        let proof = peer::Final::decode(&lock(&node.forks).last().unwrap().proof).unwrap();
        assert_eq!((proof.after, proof.block), (after, next));
        assert!(!proof.round.is_multiple_of(4), "round {}", proof.round);
    }
}

/// One relay alone hears by hand what the others say. A block that had two thirds of the first votes in its round it
/// proposes again when its turn comes back, after the turn of the one its file leaves out, which passes by whatever
/// that proposes. And what that one proposed for the next decision, while the file named it still, is not taken as that
/// decision begins.
#[test]
fn a_relay_proposes_again_what_was_backed_and_takes_no_proposal_kept_of_one_beside_it() {
    use finality::Said::{First, Proposal, Second};
    let (nodes, mut state) = stranger("finals-again", false);
    let (me, other) = (&nodes[1].0, &nodes[0].0.identity);
    let relay = keys::node_name(other.key());
    let says = |by: &keys::Identity, after, round, said| {
        let mut peer = Peer::new(&lock(&me.forks)).0;
        let vote = Message::Vote(Box::new(vote_of(by, after, round, said)));
        me.final_said("127.0.0.1:9".parse().unwrap(), &mut peer, vote).unwrap();
    };
    let mine = keys::node_name(me.identity.key());
    let said = |round, said| {
        let rests = lock(&me.votes).rests();
        rests.iter().any(|vote| vote.relay == mine && vote.message == finality::Message { round, said })
    };
    let at = |height: u64| (height, lock(&me.forks).at(usize::try_from(height).unwrap()).unwrap());
    let (after, block, next) = (lock(&me.votes).after(), at(finals::FROM), at(finals::FROM + 1));
    // For the next decision, while the file names it.
    let all = nodes[..4].iter().map(|(node, _)| keys::node_name(node.identity.key()));
    let named = lock(&me.ours).replace(Ours::naming(all));
    says(other, block, 0, Proposal(next.1, None));
    assert!(lock(&me.votes).of(&relay).is_some_and(|vote| vote.after == block), "it is kept");
    *lock(&me.ours) = named;

    let theirs = [2, 3].map(|at: usize| &nodes[at].0.identity);
    let all_say = |round, said| theirs.iter().for_each(|by| says(by, after, round, said));
    let passes_by = |round| {
        until(|| said(round, First(None, None)));
        all_say(round, First(None, None));
        until(|| said(round, Second(None)));
        all_say(round, Second(None));
    };
    says(other, after, 0, Proposal(block.1, None));
    passes_by(0);
    until(|| said(1, Proposal(block.1, None)) && said(1, First(Some(block.1), None)));
    says(theirs[0], after, 1, First(Some(block.1), None));
    until(|| said(1, Second(Some(block.1))));
    all_say(1, Second(None));
    passes_by(2);
    passes_by(3);
    says(other, after, 4, Proposal([7; 64], None));
    passes_by(4);
    until(|| said(5, Proposal(block.1, Some(1))));
    assert!(last(me).is_none());
    says(theirs[0], after, 5, First(Some(block.1), Some(1)));
    all_say(5, Second(Some(block.1)));
    until(|| lock(&me.forks).last().unwrap().at == block);

    until(|| lock(&me.votes).after() == block);
    assert_eq!(lock(&me.votes).of(&relay), None, "nor any more what was kept");
    grows(&mut state, vec![], &nodes[1..2]);
    let after = block;
    until(|| lock(&me.votes).rests().iter().any(|vote| vote.relay == mine && vote.after == after));
    until(|| said(0, First(None, None)));
}

/// Two relays are on the first list: the third's bond stands a block too short for it, the fourth's is posted after the
/// height votes begin at. Their files are away at first, so none signs, nothing is final and the blocks go on. Once
/// the files are back and each has started again, the two alone make final, in one decision, the first block for which
/// every bond counts, and the next decision goes by all four.
#[test]
fn relays_that_vote_late_make_one_block_final_by_the_first_list_and_the_next_by_the_whole_one() {
    let (first, late) = (finals::FROM - finals::BACK, finals::FROM + 2);
    let posted = [FUNDED, FUNDED, first - finals::BACK + 1, late];
    let nowhere = std::env::temp_dir().join(format!("coin-node-{}-no-names", std::process::id()));
    let (nodes, mut state) = voting_with("finals-late", posted, |_, _| Some(Ours::read(&nowhere)));
    meets(&nodes, &mut state);
    for (from, to) in [(3, 2), (4, 3)] {
        let (from, to) = (nodes[from].0.clone(), nodes[to].1.to_string());
        thread::spawn(move || from.connect(&to));
    }
    until(|| lock(&nodes[3].0.voting).len() == 2);
    assert_eq!(state.height(), late);
    let (post, whole) = (bonding(&state, &nodes[3].0.identity, 16), late + finals::BACK);
    grows(&mut state, vec![post], &nodes);
    while state.height() < whole + 2 {
        grows(&mut state, vec![], &nodes);
    }
    silent(&nodes);
    let voters = |height: u64| {
        let forks = lock(&nodes[4].0.forks);
        forks.voters(&forks.at(usize::try_from(height).unwrap()).unwrap(), finals::BACK).unwrap().len()
    };
    assert_eq!([first, whole - 1, whole].map(voters), [2, 3, 4]);

    with_names(&nodes, "finals-late");
    // What the last decision went on from, who signed in it, and how many vote in the next.
    let ended = |(node, _): &(Arc<Test>, SocketAddr)| {
        let forks = lock(&node.forks);
        let last = forks.last().unwrap();
        let proof = peer::Final::decode(&last.proof).unwrap();
        (proof.after.0, proof.votes.iter().map(|(name, _)| *name).collect::<Vec<_>>(), last.voters.len())
    };
    until(|| nodes.iter().all(|(node, _)| last(node) == Some(whole)));
    let mut two = [0, 1].map(|at| keys::node_name(nodes[at].0.identity.key())).to_vec();
    two.sort_unstable();
    assert!(nodes.iter().all(|node| ended(node) == (first, two.clone(), 4)));
    grows(&mut state, vec![], &nodes);
    until(|| nodes.iter().all(|(node, _)| last(node) == Some(whole + 1)));
    let three = |(after, signed, next): (u64, Vec<_>, usize)| (after, signed.len(), next) == (whole, 3, 4);
    assert!(nodes.iter().map(ended).all(three), "two of four are not enough any more");
    assert!(nodes.iter().all(|(node, _)| lock(&node.wrongs).is_empty()), "no honest relay signs twice");
}

/// The relays vote on through the block their terms end at. Three bonds are renewed there and stay on each list; the
/// fourth, given up long before, is on it until that block is final and on none after, and the three make each block
/// final by themselves. With the test network's numbers alone, whose terms end soon; and where terms are short
/// (`money::SHORT_FROM`) the bonds end at that height, and at each of the two periods' ends after it.
#[cfg(all(feature = "test-network", not(feature = "relay-blocks")))]
#[test]
fn relays_vote_on_while_bonds_are_renewed_and_one_that_is_not_leaves_the_list() {
    let short = money::SHORT_FROM != u64::MAX;
    let posted = if short { money::SHORT_FROM - money::TERM - money::WEEK / 2 } else { FUNDED };
    let (nodes, mut state) = voting_with("finals-renewed", [posted; 4], |_, _| None);
    for (from, to) in [(1, 0), (2, 1), (3, 2), (4, 3)] {
        let (from, to) = (nodes[from].0.clone(), nodes[to].1.to_string());
        thread::spawn(move || from.connect(&to));
    }
    until(|| nodes[1..4].iter().all(|(node, _)| lock(&node.voting).len() == 2));
    let names = [0, 1, 2, 3].map(|at| keys::node_name(nodes[at].0.identity.key()));
    let bond = |state: &State, name: &[u8; 32]| {
        let bonds = state.bonds().registered();
        bonds.iter().find(|(_, held)| held.name == *name).map(|(at, held)| (*at, held.since, held.end))
    };
    let (given, _, ends) = bond(&state, &names[3]).unwrap();
    let over = if short { ends + 2 * money::WEEK } else { ends };
    assert!(!short || ends == money::SHORT_FROM);

    // A coin for the fee, then the fourth's owner gives its bond up.
    let (owner, root) = (keys::transparent(&[4; 32], 0), state.tree().root());
    let own = |value| vec![tx::TOutput { value, t_addr: keys::t_address(&owner) }];
    let (nullifiers, t_outputs) = (vec![[30; 64], [31; 64]], own(money::COIN));
    let mut coin = Tx { nullifiers, t_outputs, ..paying_from(root) };
    coin.fee = coin.floor();
    let (nullifiers, outputs, proof) = (vec![], vec![], vec![]);
    let (t_inputs, bonded) = (vec![input(&owner, coin.id())], Some(tx::Bond::Leave(given)));
    let t_outputs = own(money::COIN - 2 * tx::STEP);
    let mut leave = Tx { nullifiers, outputs, proof, t_inputs, t_outputs, bond: bonded, ..paying_from(root) };
    leave.fee = 2 * tx::STEP;
    leave.t_inputs[0].signature = keys::t_sign(&owner, &leave.id(), [4; 32]).into();
    grows(&mut state, vec![coin], &nodes);
    grows(&mut state, vec![leave], &nodes);

    // Has the chain grow until the block at `height` is final on every node.
    let mut to = |height: u64| {
        for (node, _) in &nodes {
            node.set.store(dated(height + 3), Relaxed);
        }
        while state.height() < height + 2 {
            grows(&mut state, vec![], &nodes);
        }
        until(|| nodes.iter().all(|(node, _)| last(node) == Some(height)));
    };
    // A relay's word is good for `HELD` blocks: one is final in each of them.
    (finals::FROM + 2..ends - 3).step_by(usize::try_from(money::HELD - 20).unwrap()).for_each(&mut to);
    for height in ends - 3..=over + finals::BACK + 1 {
        to(height);
        let mut on = names[..if height < ends { 4 } else { 3 }].to_vec();
        on.sort_unstable();
        for (node, _) in &nodes {
            let forks = lock(&node.forks);
            let proof = peer::Final::decode(&forks.last().unwrap().proof).unwrap();
            let mut voters: Vec<_> = forks.last().unwrap().voters.iter().map(|(name, _)| *name).collect();
            voters.sort_unstable();
            assert_eq!((voters, proof.votes.len()), (on.clone(), 3), "after block {height}");
            assert!(height <= ends || proof.votes.iter().all(|(name, _)| *name != names[3]), "it is off the list");
        }
    }
    let renewed = Some((posted, over + coinbase::bonds::term(over)));
    assert!(names[..3].iter().all(|name| bond(&state, name).map(|(_, since, end)| (since, end)) == renewed));
    // What the fourth voted for is answered for two periods where terms are short: then all of it is back.
    assert!(bond(&state, &names[3]).is_none());
    assert_eq!(state.bonds().iter().count(), if short { 3 } else { 4 });
    assert!(nodes.iter().all(|(node, _)| lock(&node.wrongs).is_empty()), "no honest relay signs twice");
}

/// While the relays' word is good for longer than their bonds are locked, one with no file of names signs nothing.
#[test]
fn in_the_trial_a_relay_without_its_file_signs_nothing_and_elsewhere_it_needs_none() {
    let dir = |at: usize| std::env::temp_dir().join(format!("coin-node-{}-finals-bare-{at}", std::process::id()));
    let (nodes, mut state) = voting_with("finals-bare", [FUNDED; 4], |at, _| Ours::of(&dir(at)));
    assert!((0..3).all(|at| dir(at).exists() && !dir(at).join("ours").exists()));
    meets(&nodes, &mut state);
    if money::TRIAL {
        silent(&nodes);
    } else {
        until(|| nodes[..3].iter().all(|(node, _)| last(node) >= Some(finals::FROM)));
    }
}

/// On any network but the public test network a relay votes with every other, whatever file lies in its directory.
#[test]
fn a_relay_asks_whom_it_votes_with_on_the_public_test_network_alone() {
    let dir = std::env::temp_dir().join(format!("coin-node-{}-asks", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("ours"), "nobody").unwrap();
    let node = Node::open(&dir, false, Machine::here(), (|_, _| [0; 32]) as Work, (|_| true) as ProofOk).unwrap();
    assert_eq!(lock(&node.ours).is_some(), money::TRIAL);
    drop(node);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Once the relays' word is good no more (`money::HELD`), a node goes on from its last final block by no vote and no
/// proof: a period before a wrong vote goes unpunished, and in the trial later than that, for there the word is good
/// for longer than a bond is locked.
#[test]
fn a_node_takes_no_word_of_relays_whose_bonds_may_be_back() {
    let (nodes, mut state) = voting("finals-old");
    let ((node, _), from) = (&nodes[4], "127.0.0.1:1".parse().unwrap());
    grows(&mut state, vec![], &nodes[4..]);
    grows(&mut state, vec![], &nodes[4..]);
    let relays: Vec<&keys::Identity> = nodes[..3].iter().map(|(relay, _)| &relay.identity).collect();
    let named = lock(&node.forks).at(usize::try_from(finals::FROM - 10).unwrap()).unwrap();
    let time = lock(&node.forks).header(&named).unwrap().time;
    let mut proof = proven(node, finals::FROM, &[]);
    proof.after = (finals::FROM - 10, named);
    let signed = proof.signed();
    proof.votes = relays.iter().map(|one| (keys::node_name(one.key()), Box::new(one.vote(&signed, [3; 32])))).collect();
    proof.votes.sort_by_key(|(name, _)| *name);
    node.set.store(time + money::HELD * chain::TARGET + 1, Relaxed);
    node.proves(&proof, from).unwrap();
    assert_eq!(last(node), None, "a second too late");
    assert_eq!(*lock(&node.unmarked), Some(named), "and it is said");
    node.set.store(time + money::HELD * chain::TARGET, Relaxed);
    node.proves(&proof, from).unwrap();
    assert_eq!(last(node), Some(finals::FROM));
}

/// A wallet that was away hashes no header under a final block by the word of relays it knew, and all of them where
/// that word is not enough: whichever way it read, it comes to the same view.
#[test]
fn a_wallet_hashes_no_header_under_a_final_block_that_relays_it_knew_signed() {
    static REACHED: AtomicU64 = AtomicU64::new(0);
    let (nodes, mut state) = voting("finals-wallet");
    let ((node, at), from) = (&nodes[4], finals::FROM);
    let place = "127.0.0.1:1".parse().unwrap();
    for (relay, _) in &nodes[..4] {
        let (key, name) = (Box::new(*relay.identity.key()), keys::node_name(relay.identity.key()));
        let bond = state.bonds().registered().iter().find(|(_, held)| held.name == name).unwrap().0;
        let (route, signature) = (
            route::Keys::new([name; 2].concat().try_into().unwrap(), name).public(),
            Box::new([0; peer::AM_SIGNATURE]),
        );
        let mut notice = Notice { key, bond, place, route, time: node.now(), signature };
        *notice.signature = relay.identity.notice(&notice.signed(), [1; 32]);
        assert!(node.noticed(notice, None));
    }
    // The view as `ledger` has it once it read to the node's end at the clock `clock`, and how many headers it hashed.
    let read = |ledger: &mut wallet::Ledger, finals: Option<(u64, u64)>, clock: u64| {
        let (mut wallet, worked) = (reader(*at), AtomicU64::new(0));
        wallet.finals = finals;
        let work = |_: &[u8; 32], _: &[u8]| {
            worked.fetch_add(1, Relaxed);
            [0; 32]
        };
        wallet.follow(ledger, || clock, work).unwrap();
        (ledger.encode(), worked.into_inner())
    };
    let viewer = || wallet::Viewer::new(&[9; 32], 1);
    let (closed, _) = read(&mut wallet::Ledger::new(viewer()), None, now());
    // Four more relays from the next block on: too young to count until ten blocks later.
    let owner = keys::transparent(&[4; 32], 0);
    let post = |n: u8| {
        let nullifiers = vec![[n; 64], [n + 1; 64]];
        let tx = Tx { anchor: state.tree().root(), nullifiers, ..payment(node) };
        posting(tx, &keys::Identity::new([n; 32]), &owner)
    };
    let mut posts: Vec<Tx> = (100..108).step_by(2).map(post).collect();
    // Fewer in a build where relays make the blocks from an early height: all of these are mined.
    let (more, listed) = if from + 150 < money::RELAYS_FROM { (150, 20) } else { (18, 12) };
    for _ in 0..more {
        grows(&mut state, std::mem::take(&mut posts), &nodes[4..]);
    }
    let clock = dated(state.height() + 1);
    let again = |finals, clock| read(&mut wallet::Ledger::decode(viewer(), &closed).unwrap(), finals, clock);
    let (whole, all) = again(None, clock);
    assert_eq!(all, more);
    let relays: Vec<&keys::Identity> = nodes[..4].iter().map(|(relay, _)| &relay.identity).collect();
    let finish = |proof: &peer::Final| {
        let done = lock(&node.forks).finish(&proof.block, &proof.encode(), finals::BACK, now(), |_| true);
        assert!(matches!(done, Ok(forks::Finished::Final(_))));
    };
    let age = Some(NAMED);
    assert!(again(age, clock) == (whole.clone(), more), "no block is final");
    finish(&proven(node, from + 2, &relays[..2]));
    assert!(again(age, clock) == (whole.clone(), more), "half the coins");
    let mut forged = proven(node, from + 4, &relays[..3]);
    forged.votes[1].1[9] ^= 1;
    finish(&forged);
    assert!(again(age, clock) == (whole.clone(), more), "a signature that is not its relay's counts for nothing");
    finish(&proven(node, from + 6, &relays[..3]));
    assert!(again(age, clock) == (whole.clone(), more - 7), "three of four: those above it alone");
    // The same for one closed at the block that names the first decision, but not for one closed before it: relays it
    // knew may have left with their bonds whole.
    for (last, hashed) in [(NAMED.1, more - 7), (NAMED.1 - 1, more + 10)] {
        let (mut early, mut wallet) = (wallet::Ledger::new(viewer()), reader(*at));
        wallet.until = Some(last);
        wallet.follow(&mut early, || clock, |_, _| [0; 32]).unwrap();
        assert_eq!(early.end.height, last + 1);
        let (view, count) = read(&mut early, age, clock);
        assert_eq!(count, hashed, "closed at block {last}");
        assert!(view == whole);
    }
    let closed_at = dated(from - 1);
    let last = closed_at + money::word(from - 1) * chain::TARGET;
    assert_eq!(again(age, last), (whole.clone(), more - 7));
    assert!(again(age, last + 1) == (whole.clone(), more), "away too long");
    // Enough of those it knew, and three of the eight that voted by then.
    finish(&proven(node, from + listed, &relays[..3]));
    assert!(again(age, clock) == (whole.clone(), more), "the block was not final by its own decision's list");
    // A lock on the way to the block that names the decision, past where a reading hands over a part: nothing is to
    // save. Where relays vote from an early block, this chain ends before the first part.
    if !cfg!(any(feature = "test-network", feature = "public-test-network")) {
        finish(&proven(node, from + 145, &relays[..3]));
        let (mut wallet, saved) = (reader(*at), Arc::new(Mutex::new(0)));
        (wallet.finals, wallet.reached) = (age, Some(&REACHED));
        wallet.halt = Some(|| REACHED.load(Relaxed) == wallet::PART + 20);
        let keeps = Arc::clone(&saved);
        wallet.part = Some(Box::new(move |_: &[u8]| *lock(&keeps) += 1));
        let mut ledger = wallet::Ledger::decode(viewer(), &closed).unwrap();
        let ended = wallet.follow(&mut ledger, || clock, |_, _| [0; 32]).unwrap_err();
        assert_eq!((ended.kind(), ledger.end.height), (ErrorKind::Interrupted, wallet::PART + 20));
        assert!(from + 145 > wallet::PART + 80 && *lock(&saved) == 0);
    }
}

/// One node a folder, and the word that a relay never voted only where nothing says otherwise.
#[test]
fn a_final_block_is_too_old_to_go_on_from_a_period_before_its_votes_go_unpunished() {
    let (held, last) = (money::HELD, (100, 5_000));
    assert_eq!(held == money::HOLD - money::WEEK, !money::TRIAL);
    let clock = 5_000 + held * chain::TARGET;
    assert!(!chain::outlived(last, 101 + held, clock));
    assert!(chain::outlived(last, 101, clock + 1), "by the clock");
    assert!(chain::outlived(last, 102 + held, 5_000), "by the blocks since");
}

/// A wallet goes by the work of what follows its last block from a period before the first bond of the relays it knew
/// may be free, under the long terms, as they end and under the short ones.
#[test]
fn a_wallet_takes_no_relays_word_whose_bond_may_be_free() {
    use money::{HELD, HOLD, SHORT_FROM, SHORT_HOLD, WEEK, word};
    assert!(money::TRIAL || SHORT_FROM != u64::MAX || word(100) == HELD);
    for height in [100, SHORT_FROM.saturating_sub(HOLD + 1), SHORT_FROM - SHORT_HOLD, SHORT_FROM - 1, SHORT_FROM] {
        let short = height.saturating_add(SHORT_HOLD);
        let free = height.saturating_add(HOLD).min(if short < SHORT_FROM { SHORT_FROM } else { short });
        if free == u64::MAX {
            continue;
        }
        let held = free - WEEK - height;
        assert_eq!(word(height), held, "closed at block {height}");
        let clock = 5_000 + held * chain::TARGET;
        assert!(!chain::unlocked((height, 5_000), height + 1 + held, clock));
        assert!(chain::unlocked((height, 5_000), height + 1, clock + 1), "by the clock");
        assert!(chain::unlocked((height, 5_000), height + 2 + held, 5_000), "by the blocks since");
    }
}

#[test]
fn a_folder_has_one_node_and_a_relays_file_of_votes_is_made_with_its_key() {
    let dir = std::env::temp_dir().join(format!("coin-node-{}-held", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let open = || Node::open(&dir, false, Machine::here(), (|_, _| [0; 32]) as Work, (|_| true) as ProofOk);
    let says = |end: io::Result<()>| end.map_err(|e| e.to_string());
    assert!(says(votes_new(&dir)).is_err_and(|e| e.contains("no relay's key")) && !dir.exists(), "nothing is made");
    let node = open().unwrap();
    assert!(open().is_err_and(|e| e.to_string().contains("another node runs")));
    assert!(says(votes_new(&dir)).is_err_and(|e| e.contains("another node runs")));
    let relay = keys::Identity::new(std::fs::read(dir.join("identity")).unwrap().try_into().unwrap());
    drop(node);
    assert!(says(votes_new(&dir)).is_err_and(|e| e.contains("already")), "it was made with the key");
    // One of the two files is lost, or was put aside: the relay may have voted.
    std::fs::remove_file(dir.join("votes")).unwrap();
    for (left, next) in [("votes2", "votes.old"), ("votes.old", "votes2.old"), ("votes2.old", "gone")] {
        assert!(says(votes_new(&dir)).is_err_and(|e| e.contains("already")), "{left} is there");
        std::fs::rename(dir.join(left), dir.join(next)).unwrap();
    }
    assert_eq!(says(votes_new(&dir)), Ok(()));
    // The one file of a key made before there were two.
    std::fs::remove_file(dir.join("votes2")).unwrap();
    std::fs::write(dir.join("votes"), [&zero()[..], &[0; 72]].concat()).unwrap();
    assert!(says(votes_new(&dir)) == Ok(()) && dir.join("votes2").exists());
    // The last final block kept there has this relay's vote.
    std::fs::remove_file(dir.join("votes")).unwrap();
    std::fs::remove_file(dir.join("votes2")).unwrap();
    let node = open().unwrap();
    let first = lock(&node.forks).state().tip();
    let proof = peer::Final { after: (0, [0; 64]), block: first, round: 0, votes: vec![] };
    let signature = Box::new(relay.vote(&proof.signed(), [3; 32]));
    let proof = peer::Final { votes: vec![(keys::node_name(relay.key()), signature)], ..proof };
    lock(&node.forks).finish(&first, &proof.encode(), 0, now(), |_| true).unwrap();
    drop(node);
    assert!(says(votes_new(&dir)).is_err_and(|e| e.contains("has voted")));
    // One of the relays' own there without its proof says nothing of who voted.
    if money::RELAYS_FROM != u64::MAX {
        std::fs::write(dir.join("final"), [&money::RELAYS_FROM.to_le_bytes()[..], &[0; 72]].concat()).unwrap();
        assert!(says(votes_new(&dir)).is_err_and(|e| e.contains("without its proof")));
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn a_node_fetches_the_chain_a_final_block_is_on_from_the_peer_that_shows_it() {
    let (nodes, ours, theirs, blocks, proof) = split("finals-fetch");
    let ((has, has_at), (node, _)) = (&nodes[3], &nodes[4]);
    for b in &blocks {
        assert_eq!(lock(&has.forks).add(b, |_, _| [0; 32], now(), |_| true), Ok(true));
    }
    has.proves(&proof, "127.0.0.1:1".parse().unwrap()).unwrap();
    assert_eq!((last(has), last(node)), (Some(finals::FROM), None));
    let (from, to) = (node.clone(), has_at.to_string());
    thread::spawn(move || from.connect(&to));
    until(|| last(node) == Some(finals::FROM) && lock(&node.forks).state().tip() == theirs.tip());
    assert!(ours.height() > theirs.height() && lock(&has.forks).state().tip() == theirs.tip());
}
