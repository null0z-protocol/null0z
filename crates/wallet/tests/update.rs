//! `wallet serve` tells the app that it is out of date when a relay it was started with by name, with a bond on the
//! chain, runs a newer protocol, and takes it back when the relay no longer does (`src/serve.rs`). The program and
//! the chain are the real ones; the relay is this test, which says whatever protocol it likes.
#![cfg(not(feature = "public-test-network"))] // whose release checkpoint no chain made here can hold

use forks::Forks;
use keys::Identity;
use peer::Message;
use state::Block;
use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::Duration;
use wallet::{Ledger, Payment, Posting, Viewer};

/// The seed of the wallet that mines the chain and posts the relay's bond.
const SEED: [u8; 32] = [1; 32];
/// What the posting puts at the bond's address, for its changes' fees.
const SIGNS: u64 = 1_000_000;

/// The next block on `chain`, at its scheduled time, so at the lowest difficulty, which any hash meets.
fn block(chain: &Forks, to: &keys::Address, txs: Vec<tx::Tx>) -> Block {
    let state = chain.state();
    let (height, fees) = (state.height(), txs.iter().map(|tx| tx.fee).sum::<u64>());
    let time = chain::GENESIS_TIME + height * chain::TARGET;
    let header = chain::Header {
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
    assert_eq!(header.difficulty, chain::START, "block {height}");
    let coinbase = coinbase::pay(height, &[(to.clone(), money::reward(height) + fees)], [1; 32]);
    let mut block = Block {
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
    block.header.txs = block.txs_root();
    block
}

/// The posting of `relay`'s bond from what `ledger` holds, `None` until a reward is ripe. It has no proof, which the
/// chain below asks for none and a wallet leaves to the nodes.
fn posting(ledger: &Ledger, relay: &Identity) -> Option<tx::Tx> {
    let (address, height) = (wallet::BONDS.start, ledger.end.height);
    let owner = keys::t_address(&keys::transparent(&SEED, address));
    let open = tx::POST + 8 + keys::T_ADDR;
    let (coins, fee) = wallet::choose(ledger.free(), 0, money::BOND + SIGNS, open, ledger.scale())?;
    let claim =
        tx::Claim::new(relay, &owner, chain::GENESIS_TIME + height * chain::TARGET + tx::Claim::LASTS / 2, [2; 32]);
    let bond = Some(Posting { claim, address, value: money::BOND });
    let t_to = vec![tx::TOutput { value: SIGNS, t_addr: owner }];
    let pay = Payment { coins: &coins, public: &[], to: &[], t_to, fee, swap: None, save: None, bond, passing: None };
    let (mut tx, _) = wallet::spend(&SEED, pay, ledger.anchor_of(coins[0].0.pool), height, [3; 32]).unwrap();
    tx.proof = vec![1];
    Some(tx)
}

/// A chain in `folder` as long as it takes for `relay` to be registered by its bond.
fn bonded(folder: &Path, relay: &Identity) -> Forks {
    let mut chain = Forks::open(folder, false, state::Machine::here().into(), |_| true).unwrap();
    let to = keys::address(&SEED, 0);
    let mut ledger = Ledger::new(Viewer::new(&SEED, 1));
    ledger.bond_addrs = vec![keys::t_address(&keys::transparent(&SEED, wallet::BONDS.start))];
    let mut last = chain.block(&chain.state().tip()).unwrap();
    loop {
        assert!(ledger.add(last, u64::MAX, |_, _| [0; 32]));
        if !chain.state().bonds().counts().is_empty() {
            return chain;
        }
        last = block(&chain, &to, posting(&ledger, relay).into_iter().collect());
        assert!(chain.add(&last, |_, _| [0; 32], u64::MAX, |_| true).unwrap(), "block {}", last.header.height);
        assert!(last.header.height < money::MATURITY + 10, "no bond is on the chain");
    }
}

/// Answers a wallet's questions on `stream` as `relay`, which says it runs `protocol`, until the wallet ends the link.
fn answer(mut stream: TcpStream, relay: &Identity, protocol: u32, chain: &Mutex<Forks>) -> std::io::Result<()> {
    let (mut seal, mut open) = link::accept(&mut stream, [4; 32])?;
    let signature = relay.sign(seal.name(), [5; 32]);
    seal.send(&mut stream, &Message::Am(Box::new(*relay.key()), Box::new(signature), protocol).encode())?;
    loop {
        let said = match Message::decode(&open.receive(&mut stream)?) {
            Some(Message::GetRelays) => Some(Message::Relays(vec![])),
            Some(ask) => peer::served(&ask, &chain.lock().unwrap()),
            None => None,
        };
        if let Some(said) = said {
            seal.send(&mut stream, &said.encode())?;
        }
    }
}

#[test]
fn serve_says_an_update_is_needed_while_a_bonded_relay_named_at_its_start_runs_a_newer_protocol() {
    let folder = std::env::temp_dir().join(format!("coin-serve-update-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&folder);
    let relay = Arc::new(Identity::new([6; 32]));
    let chain = Arc::new(Mutex::new(bonded(&folder.join("chain"), &relay)));
    let protocol = Arc::new(AtomicU32::new(peer::PROTOCOL + 1));
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let name = keys::node_name(relay.key()).iter().fold(String::new(), |hex, byte| hex + &format!("{byte:02x}"));
    let node = format!("{}={name}", listener.local_addr().unwrap());
    let says = Arc::clone(&protocol);
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let (relay, chain, protocol) = (Arc::clone(&relay), Arc::clone(&chain), says.load(Ordering::Relaxed));
            std::thread::spawn(move || answer(stream, &relay, protocol, &chain));
        }
    });

    let mut serve = Command::new(env!("CARGO_BIN_EXE_wallet"))
        .args(["serve", &folder.join("store").to_string_lossy(), &node])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = serve.stdin.take().unwrap();
    let (tell, told) = mpsc::channel();
    let lines = BufReader::new(serve.stdout.take().unwrap()).lines();
    std::thread::spawn(move || lines.map_while(Result::ok).try_for_each(|line| tell.send(line)));
    input.write_all(b"{\"id\":1,\"call\":\"new\",\"passphrase\":\"one\"}\n").unwrap();
    // A minute and a half without a line is the failure: the wallet follows its node every 10 s. The new wallet's
    // words are in the first answer, so what it said before is not printed.
    let next = || loop {
        let line = told.recv_timeout(Duration::from_secs(90)).expect("the wallet said no more of an update");
        if line.starts_with(r#"{"event":"update""#) {
            return line;
        }
    };
    assert_eq!(next(), r#"{"event":"update","needed":true}"#);
    protocol.store(peer::PROTOCOL, Ordering::Relaxed);
    assert_eq!(next(), r#"{"event":"update","needed":false}"#, "the relay runs the wallet's protocol again");

    drop(input);
    assert!(serve.wait().unwrap().success());
    std::fs::remove_dir_all(&folder).unwrap();
}
