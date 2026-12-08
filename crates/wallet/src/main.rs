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
//! The store is a file the wallet keeps its view of the chain in, sealed under a key from the words, so it reads
//! only the blocks since. It is made if it is not there, and made again from the first block if the node's chain
//! is not the one it followed. The wallet checks each header's proof of work (which takes 256 MB) and watches
//! addresses 0 to 3.

use keys::Seed;
use std::io::{self, Error, ErrorKind, Read};
use std::net::TcpStream;
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use wallet::{Ledger, Node, Payment, Viewer};
use zeroize::Zeroizing;

/// A view of the chain, the link to the node it came from, and the view now in the store.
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
        ["pay", store, node, file, amount, memo @ ..] if memo.len() <= 1 => {
            let to = wallet::parse(std::fs::read_to_string(file)?.trim()).ok_or(ErrorKind::InvalidInput)?;
            let amount = amount.parse().map_err(|_| ErrorKind::InvalidInput)?;
            let text = memo.first().map_or(&[][..], |memo| memo.as_bytes());
            let mut memo = [0; note::MEMO];
            memo.get_mut(..text.len()).ok_or(ErrorKind::InvalidInput)?.copy_from_slice(text);
            let seed = seed()?;
            let (ledger, mut node, saved) = chain(&seed, Path::new(store), node)?;
            let (coins, fee) = wallet::choose(ledger.free(), 1, amount).ok_or_else(|| Error::other("too little"))?;
            let pay = Payment { coins: &coins, public: &[], to: &[(to, amount, memo)], t_to: vec![], fee };
            let (tx, witness) = wallet::spend(&seed, pay, ledger.anchor(), ledger.end.height, *random()?)
                .ok_or_else(|| Error::other("the notes do not make this payment"))?;
            println!("paying {amount} and a fee of {fee}; proving");
            let spent = tx.nullifiers.clone();
            node.send(wallet::prove(tx, 0, &witness))?;
            // The store is of an earlier block; it learns of the payment so the next run leaves these notes alone.
            if let Some(mut kept) = saved.and_then(|saved| Ledger::decode(Viewer::new(&seed, ADDRESSES), &saved)) {
                kept.sent.extend(spent.into_iter().map(|nullifier| (nullifier, ledger.end.height)));
                save(&seed, Path::new(store), &kept.encode())?;
            }
            println!("sent; the balance shows it once it is mined");
        }
        _ => {
            eprintln!(
                "usage: wallet new | address <index> | balance <store> <node> | pay <store> <node> <file> <amount> [memo]"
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

/// The chain of the node at `at` as this wallet sees it, from the view in `store` on; the link to that node; and
/// the view now in the store, which is brought up to a little before the chain's end.
fn chain(seed: &Seed, store: &Path, at: &str) -> io::Result<Followed> {
    let stream = TcpStream::connect(at)?;
    stream.set_read_timeout(Some(WAIT))?;
    stream.set_write_timeout(Some(WAIT))?;
    let (new, mut node) = (|| Ledger::new(Viewer::new(seed, ADDRESSES)), Node::connect(stream, *random()?)?);
    let mut saved = std::fs::read(store).ok().and_then(|sealed| wallet::stored(seed, &sealed));
    let kept = saved.as_ref().and_then(|saved| Ledger::decode(Viewer::new(seed, ADDRESSES), saved));
    let (now, work) =
        (SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |since| since.as_secs()), randomx::work());
    let mut ledger = kept.unwrap_or_else(new);
    let mut settled = node.follow(&mut ledger, now, &work);
    if saved.is_some() && settled.as_ref().is_err_and(|e| e.kind() == ErrorKind::InvalidData) {
        // The node's chain left the stored one below where it was saved: read it from the first block.
        (ledger, saved) = (new(), None);
        settled = node.follow(&mut ledger, now, &work);
    }
    if let Some(settled) = settled? {
        save(seed, store, &settled)?;
        saved = Some(settled);
    }
    Ok((ledger, node, saved))
}

/// Fresh bytes from the operating system.
fn random<const N: usize>() -> io::Result<Zeroizing<[u8; N]>> {
    let mut bytes = Zeroizing::new([0; N]);
    getrandom::fill(&mut bytes[..]).map_err(|_| ErrorKind::Other)?;
    Ok(bytes)
}
