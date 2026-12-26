//! The commands of full contracts (spec: "Full contracts"): one put on the chain (`contract-put`), one called
//! (`contract-call`), and what one has (`contract-show`).

use super::items::{held, open};
use super::multi::{described, unplaced};
use super::release::hex;
use super::{WAIT, connect, random, say, t_address, units};
use calls::Done;
use keys::Seed;
use peer::Message;
use std::collections::BTreeSet;
use std::io::{self, Error, ErrorKind};
use std::net::TcpStream;
use std::time::Instant;
use tx::{Asset, To, Tx};
use wallet::calling::{Calling, Ready, within};
use wallet::{Ledger, Node, Paid, Public, coins, t_text};

/// `contract-put <program file> <coins> <words> [<item>[=<amount>]]...` puts a contract on the chain, and `contract-call
/// <contract> <coins> <words> [<item>[=<amount>]]...` calls one: with words in hex or none for `-`, and the wallet's items,
/// of a token so much as it says. The call is done here first, and what comes back is said.
pub fn made(
    command: &str,
    rest: &[&str],
    seed: &Seed,
    ledger: &Ledger,
    node: &mut Node<TcpStream>,
) -> io::Result<(Tx, u64, Paid)> {
    let [what, given, words, items @ ..] = rest else { return super::usage() };
    let to = if command == "contract-put" { To::New(std::fs::read(what)?) } else { To::At(t_address(what)?) };
    let words = bytes(if *words == "-" { "" } else { words })?;
    let (from, things) = items.iter().map(|item| part(ledger, item)).collect::<io::Result<_>>()?;
    let calling = Calling { by: 0, to, words, coins: units(given)?, gives: things, from, payer: None };
    let ready = calling.ready(ledger, within(Instant::now() + WAIT, |question| node.answer(question)))?;
    let Some(full) = &ready.tx.full else { return Err(ErrorKind::InvalidData.into()) };
    let fee = coins(ready.tx.fee);
    say(&format!("calls {} for a fee of {fee}, and {} for what it keeps", t_text(&ready.at), coins(full.lays)));
    came(&ready.done);
    let (least, things) = &full.least;
    let least: Vec<_> = [format!("{} NLZ", coins(*least))].into_iter().chain(things.iter().map(described)).collect();
    say(&if full.least.0 == 0 {
        "nothing comes back to this wallet".into()
    } else {
        format!("if less than {} comes back to this wallet, the call takes its fee alone", least.join(" and "))
    });
    signed(ready, seed)
}

/// The transaction of `ready` as the wallet sends and lists it.
pub fn signed(ready: Ready, seed: &Seed) -> io::Result<(Tx, u64, Paid)> {
    let Some(full) = &ready.tx.full else { return Err(ErrorKind::InvalidData.into()) };
    let (at, paid) = (ready.at, full.coins + full.lays);
    Ok(open(ready.signed(seed, *random()?), &at, paid))
}

/// `contract-show <node> <contract> [<key>]...` prints a contract as a node has it, and what lies under each key, in hex.
pub fn show(node: &str, at: &str, keys: &[&str]) -> io::Result<()> {
    let at = t_address(at)?;
    let keys = keys.iter().map(|key| bytes(key)).collect::<io::Result<BTreeSet<_>>>()?;
    let Message::Contract(found) = connect(node)?.answer(Message::GetContract(at, keys.clone()))? else {
        return Err(ErrorKind::InvalidData.into());
    };
    let found = found.ok_or_else(|| Error::other("there is no contract at that address"))?;
    println!("contract {}", t_text(&at));
    println!("program {}", hex(&found.program));
    println!(
        "it has {} NLZ, and {} bytes on {} more",
        coins(found.coins),
        found.size,
        coins(calls::deposit(found.size))
    );
    for key in keys {
        println!("{}: {}", hex(&key), found.kept.get(&key).map_or_else(|| "nothing".into(), |value| hex(value)));
    }
    Ok(())
}

/// Says what comes out of a call, as it was tried here.
fn came(done: &Done) {
    say(&format!("it took {} steps here", done.steps));
    for out in &done.outs {
        let with = out.carries.as_ref().map_or_else(String::new, |thing| format!(" with {}", described(thing)));
        say(&format!("{} gets {} NLZ{with}", t_text(&out.to), coins(out.coins)));
    }
}

/// The wallet's item a call gives, `<item>[=<amount>]`, and what of it.
pub fn part(ledger: &Ledger, item: &str) -> io::Result<((Public, Asset), Asset)> {
    let (code, amount) = item.split_once('=').map_or((item, None), |(code, amount)| (code, Some(amount)));
    let (coin, all) = held(ledger, code)?;
    let given = match (all, amount) {
        (all, None) => all.clone(),
        (Asset::Token(token, most), Some(amount)) => {
            let amount = unplaced(amount, token.places).filter(|amount| (1..=*most).contains(amount));
            Asset::Token(*token, amount.ok_or_else(|| Error::other("the item does not hold so much of that token"))?)
        }
        (Asset::Object { .. }, Some(_)) => return Err(Error::other("an object goes whole")),
    };
    Ok(((coin.clone(), all.clone()), given))
}

fn bytes(text: &str) -> io::Result<Vec<u8>> {
    login::bytes(text).ok_or_else(|| Error::other(format!("{text}: not bytes in hex")))
}
