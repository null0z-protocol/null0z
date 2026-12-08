//! The wallet program, so far (spec: "Keys and addresses", "Wallets"): `wallet new` prints 24 new words, and
//! `wallet address <index>` reads the 24 words from standard input and prints that address as text.
//!
//! The words go in by standard input, not as an argument, so they are not in the list of running programs.

use std::io::{self, ErrorKind, Read};
use zeroize::Zeroizing;

fn main() -> io::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match &args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["new"] => {
            let mut seed = Zeroizing::new([0; 32]);
            getrandom::fill(&mut seed[..]).map_err(|_| ErrorKind::Other)?;
            println!("{}", *wallet::words(&seed));
        }
        ["address", index] => {
            let mut words = Zeroizing::new(String::new());
            io::stdin().read_to_string(&mut words)?;
            let seed = wallet::seed(&words).ok_or(ErrorKind::InvalidInput)?;
            let index = index.parse().map_err(|_| ErrorKind::InvalidInput)?;
            println!("{}", wallet::text(&keys::address(&seed, index)));
        }
        _ => {
            eprintln!("usage: wallet new | wallet address <index>");
            return Err(ErrorKind::InvalidInput.into());
        }
    }
    Ok(())
}
