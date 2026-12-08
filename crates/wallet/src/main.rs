//! The wallet program (spec: "Keys and addresses", "Wallets"). Each command but `new` reads the 24 words from
//! standard input, not as an argument, so they are not in the list of running programs.
//!
//! - `wallet new` prints 24 new words.
//! - `wallet address <index>` prints that address as text.
//! - `wallet balance <store> <node>` follows the chain of the node at that network address and prints what the
//!   wallet holds.
//! - `wallet pay <store> <node> <file> <amount> [memo]` pays the address whose text is in the file, in the
//!   smallest units, with the fee of the transaction's shape. Proving takes seconds.
//!
//! - `wallet sent <store> <node>` lists the payments the wallet sent, and whether each is mined.
//!
//! `<node>` is one network address or several with commas between: each is asked for the chain, and the wallet
//! takes the one with the most work, as a node does. One honest node among them is enough to see the real chain.
//!
//! The store is a file the wallet keeps its view of the chain in, sealed under a key from the words, so it reads
//! only the blocks since. It is made if it is not there, and made again from the first block if the node's chain
//! is not the one it followed. The wallet checks each header's proof of work (which takes 256 MB) and watches
//! addresses 0 to 3.

use keys::Seed;
use std::io::{self, Error, ErrorKind, Read};
use std::net::TcpStream;
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use wallet::{Ledger, Node, Paid, Payment, Viewer};
use zeroize::Zeroizing;

/// A view of the chain, the link to the node it came from, and a view to keep in the store.
type Followed = (Ledger, Node<TcpStream>, Option<Zeroizing<Vec<u8>>>);

/// Addresses the program watches.
const ADDRESSES: u32 = 4;
/// How long the node may take over one message.
const WAIT: Duration = Duration::from_secs(60);

fn main() -> io::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match &args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["new"] => println!("{}", *wallet::words(&*random()?)),
        ["address", index] => {
            let index = index.parse().map_err(|_| ErrorKind::InvalidInput)?;
            println!("{}", wallet::text(&keys::address(&*seed()?, index)));
        }
        ["balance", store, node] => {
            let (ledger, ..) = chain(&*seed()?, Path::new(store), node)?;
            let held: u64 = ledger.notes.iter().map(|(coin, _)| coin.note.value).sum();
            let (notes, waiting) = (ledger.notes.len(), ledger.notes.len() - ledger.free().count());
            println!(
                "{held} in {notes} notes, {waiting} of them in payments not yet mined, at block {}",
                ledger.end.height
            );
        }
        ["sent", store, node] => {
            let (ledger, ..) = chain(&*seed()?, Path::new(store), node)?;
            for paid in &ledger.paid {
                let state = match paid.mined {
                    Some(height) => format!("mined in block {height}"),
                    None if paid.at + wallet::PENDING > ledger.end.height => "not yet mined".into(),
                    None => "not mined".into(),
                };
                let owner = paid.owner.first_chunk().map_or(0, |start| u64::from_be_bytes(*start));
                let memo = String::from_utf8_lossy(paid.memo.split(|byte| *byte == 0).next().unwrap_or(&[]));
                println!(
                    "at block {}: {} and a fee of {} to owner tag {owner:016x}, {state}; memo: {memo}",
                    paid.at, paid.amount, paid.fee
                );
            }
        }
        ["pay", store, node, file, amount, memo @ ..] if memo.len() <= 1 => {
            let to = wallet::parse(std::fs::read_to_string(file)?.trim()).ok_or(ErrorKind::InvalidInput)?;
            let amount = amount.parse().map_err(|_| ErrorKind::InvalidInput)?;
            let text = memo.first().map_or(&[][..], |memo| memo.as_bytes());
            let mut memo = [0; note::MEMO];
            memo.get_mut(..text.len()).ok_or(ErrorKind::InvalidInput)?.copy_from_slice(text);
            let (seed, owner) = (seed()?, to.owner);
            let (ledger, mut node, saved) = chain(&seed, Path::new(store), node)?;
            let (coins, fee) = wallet::choose(ledger.free(), 1, amount).ok_or_else(|| Error::other("too little"))?;
            let pay = Payment { coins: &coins, public: &[], to: &[(to, amount, memo)], t_to: vec![], fee };
            let (tx, witness) = wallet::spend(&seed, pay, ledger.anchor(), ledger.end.height, *random()?)
                .ok_or_else(|| Error::other("the notes do not make this payment"))?;
            println!("paying {amount} and a fee of {fee}; proving");
            let (spent, at) = (tx.nullifiers.clone(), ledger.end.height);
            let paid = Paid { nullifier: spent[0], owner, amount, fee, at, mined: None, memo };
            node.send(wallet::prove(tx, 0, &witness))?;
            // The store is of an earlier block, or of none yet; it learns of the payment so the next run leaves
            // these notes alone and lists it.
            let viewer = || Viewer::new(&seed, ADDRESSES);
            let kept = saved.and_then(|saved| Ledger::decode(viewer(), &saved));
            let mut kept = kept.unwrap_or_else(|| Ledger::new(viewer()));
            kept.sent.extend(spent.into_iter().map(|nullifier| (nullifier, at)));
            kept.paid.push(paid);
            save(&seed, Path::new(store), &kept.encode())?;
            println!("sent; the balance shows it once it is mined");
        }
        _ => {
            eprintln!(
                "usage: wallet new | address <index> | balance <store> <node> | sent <store> <node> |                  pay <store> <node> <file> <amount> [memo]"
            );
            return Err(ErrorKind::InvalidInput.into());
        }
    }
    Ok(())
}

/// The seed of the 24 words on standard input.
fn seed() -> io::Result<Zeroizing<Seed>> {
    let mut words = Zeroizing::new(String::new());
    io::stdin().read_to_string(&mut words)?;
    Ok(wallet::seed(&words).ok_or(ErrorKind::InvalidInput)?)
}

/// The view in `store`, sealed, by way of a second file so that a crash leaves the old one whole.
fn save(seed: &Seed, store: &Path, view: &[u8]) -> io::Result<()> {
    let new = store.with_extension("new");
    std::fs::write(&new, wallet::store(seed, view, *random()?))?;
    std::fs::rename(new, store)
}

/// The chain with the most work among those of the nodes at `nodes` as this wallet sees it, from the view in
/// `store` on; the link to the node that gave it; and the view now in the store, which is brought up to a little
/// before that chain's end. A node that does not answer, or whose chain breaks a rule, is passed over.
fn chain(seed: &Seed, store: &Path, nodes: &str) -> io::Result<Followed> {
    let mut saved = std::fs::read(store).ok().and_then(|sealed| wallet::stored(seed, &sealed));
    let (work, mut most) = (randomx::work(), None::<(Ledger, Node<TcpStream>)>);
    for at in nodes.split(',') {
        match follow(seed, saved.as_ref(), at, &work) {
            Ok((ledger, node, settled)) if most.as_ref().is_none_or(|(most, _)| ledger.end.total > most.end.total) => {
                if let Some(settled) = settled {
                    save(seed, store, &settled)?;
                    saved = Some(settled);
                }
                most = Some((ledger, node));
            }
            Ok((ledger, ..)) if most.as_ref().is_some_and(|(most, _)| ledger.end.id != most.end.id) => {
                eprintln!("{at} has a chain with less work");
            }
            Ok(_) => {}
            Err(e) => eprintln!("{at}: {e}"),
        }
    }
    let (ledger, node) = most.ok_or_else(|| Error::other("no node gave a chain"))?;
    Ok((ledger, node, saved))
}

/// The chain of the node at `at`, from the `saved` view on, and what of it is settled enough to save.
fn follow(
    seed: &Seed,
    saved: Option<&Zeroizing<Vec<u8>>>,
    at: &str,
    work: impl Fn(&[u8; 32], &[u8]) -> [u8; 32],
) -> io::Result<Followed> {
    let stream = TcpStream::connect(at)?;
    stream.set_read_timeout(Some(WAIT))?;
    stream.set_write_timeout(Some(WAIT))?;
    let mut node = Node::connect(stream, *random()?)?;
    let kept = saved.and_then(|saved| Ledger::decode(Viewer::new(seed, ADDRESSES), saved));
    let (now, stored) =
        (SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |since| since.as_secs()), kept.is_some());
    let mut ledger = kept.unwrap_or_else(|| Ledger::new(Viewer::new(seed, ADDRESSES)));
    let mut settled = node.follow(&mut ledger, now, &work);
    if stored && settled.as_ref().is_err_and(|e| e.kind() == ErrorKind::InvalidData) {
        // The node's chain left the stored one below where it was saved: read it from the first block.
        ledger = ledger.again();
        settled = node.follow(&mut ledger, now, &work);
    }
    Ok((ledger, node, settled?))
}

/// Fresh bytes from the operating system.
fn random<const N: usize>() -> io::Result<Zeroizing<[u8; N]>> {
    let mut bytes = Zeroizing::new([0; N]);
    getrandom::fill(&mut bytes[..]).map_err(|_| ErrorKind::Other)?;
    Ok(bytes)
}
