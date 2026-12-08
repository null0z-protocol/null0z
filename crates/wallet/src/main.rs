//! The wallet program (spec: "Keys and addresses", "Wallets"). Each command but `new` reads the 24 words from
//! standard input, not as an argument, so they are not in the list of running programs.
//!
//! - `wallet new` prints 24 new words.
//! - `wallet address <index>` prints that address as text.
//! - `wallet balance <node>` follows the chain of the node at that network address and prints what the wallet
//!   holds.
//! - `wallet pay <node> <file> <amount> [memo]` pays the address whose text is in the file, in the smallest
//!   units, with the fee of the transaction's shape. Proving takes seconds.
//!
//! The wallet keeps nothing on disk yet: it reads the whole chain each time, checking each header's proof of work
//! (which takes 256 MB), and watches addresses 0 to 3.

use keys::Seed;
use std::io::{self, Error, ErrorKind, Read};
use std::net::TcpStream;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use wallet::{Ledger, Node, Payment, Viewer};
use zeroize::Zeroizing;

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
        ["balance", node] => {
            let (ledger, _) = chain(&*seed()?, node)?;
            let held: u64 = ledger.notes.iter().map(|(coin, _)| coin.note.value).sum();
            println!("{held} in {} notes, at block {}", ledger.notes.len(), ledger.end.height);
        }
        ["pay", node, file, amount, memo @ ..] if memo.len() <= 1 => {
            let to = wallet::parse(std::fs::read_to_string(file)?.trim()).ok_or(ErrorKind::InvalidInput)?;
            let amount = amount.parse().map_err(|_| ErrorKind::InvalidInput)?;
            let text = memo.first().map_or(&[][..], |memo| memo.as_bytes());
            let mut memo = [0; note::MEMO];
            memo.get_mut(..text.len()).ok_or(ErrorKind::InvalidInput)?.copy_from_slice(text);
            let seed = seed()?;
            let (ledger, mut node) = chain(&seed, node)?;
            let (coins, fee) = wallet::choose(&ledger.notes, 1, amount).ok_or_else(|| Error::other("too little"))?;
            let pay = Payment { coins: &coins, public: &[], to: &[(to, amount, memo)], t_to: vec![], fee };
            let (tx, witness) = wallet::spend(&seed, pay, ledger.anchor(), ledger.end.height, *random()?)
                .ok_or_else(|| Error::other("the notes do not make this payment"))?;
            println!("paying {amount} and a fee of {fee}; proving");
            node.send(wallet::prove(tx, 0, &witness))?;
            println!("sent; the balance shows it once it is mined");
        }
        _ => {
            eprintln!("usage: wallet new | address <index> | balance <node> | pay <node> <file> <amount> [memo]");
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

/// The chain of the node at `at` as this wallet sees it, and the link to that node.
fn chain(seed: &Seed, at: &str) -> io::Result<(Ledger, Node<TcpStream>)> {
    let stream = TcpStream::connect(at)?;
    stream.set_read_timeout(Some(WAIT))?;
    stream.set_write_timeout(Some(WAIT))?;
    let (mut ledger, mut node) = (Ledger::new(Viewer::new(seed, ADDRESSES)), Node::connect(stream, *random()?)?);
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |since| since.as_secs());
    node.follow(&mut ledger, now, randomx::work())?;
    Ok((ledger, node))
}

/// Fresh bytes from the operating system.
fn random<const N: usize>() -> io::Result<Zeroizing<[u8; N]>> {
    let mut bytes = Zeroizing::new([0; N]);
    getrandom::fill(&mut bytes[..]).map_err(|_| ErrorKind::Other)?;
    Ok(bytes)
}
