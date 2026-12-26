//! The commands that move a token or an object in the open: given away (`item-give`), offered to whoever pays the price
//! (`offer-make`), bought (`offer-buy`) or taken back (`offer-cancel`), with what each will cost, and an offer's text
//! read (`offer-show`). A trade for a private payment is `items`' own.

use super::items::{carrying, given, held, named, open, paying};
use super::multi::described;
use super::{Reader, open_units, random, say, t_address};
use keys::{Seed, TAddr};
use std::io::{self, Error, ErrorKind, Write};
use tx::{Asset, Tx};
use wallet::offer::{Lot, Offer, taken};
use wallet::{Ledger, Paid, Public, coins, t_text};

/// The commands here that send something.
pub const COMMANDS: [&str; 4] = ["item-give", "offer-make", "offer-buy", "offer-cancel"];

/// A command worked out as far as it goes without the words.
struct Plan<'a> {
    act: Act<'a>,
    /// The coin it moves, and what that carries.
    moves: (Public, Asset),
    /// The plain coins that pay for it and the fee.
    paid: Vec<Public>,
    fee: u64,
}

enum Act<'a> {
    Give(TAddr),
    /// An offer, and the file its text goes to.
    Offer(Offer, &'a str),
    Buy(Lot),
    Cancel(Lot),
}

/// `offer-show <offer file>` prints what the offer is of, its price and its seller.
pub fn show(given: &str) -> io::Result<()> {
    let Lot { offer, coin, asset, .. } = read(given)?;
    println!("{}, in a coin of {} NLZ", described(&asset), coins(coin.value));
    println!("for {} NLZ, paid to {}", coins(offer.price), t_text(&offer.seller));
    if let Some(buyer) = offer.buyer {
        println!("offered to {} alone", t_text(&buyer));
    }
    Ok(())
}

/// The fee [`made`] will pay for `command` now.
pub fn fee(command: &str, rest: &[&str], ledger: &Ledger) -> io::Result<u64> {
    Ok(planned(command, rest, ledger)?.fee)
}

/// `item-give <item> <public address>` gives an item of the wallet's away; `offer-make <item> <price> <offer file>
/// [<buyer's public address>]` puts one where whoever pays the wallet's address 0 the price takes it, or the one buyer
/// alone, and writes the offer into a new file, or into none for `-`; `offer-buy <offer file>` pays the price and brings
/// the item to this wallet's address 0, or to the one of its addresses it is offered to; `offer-cancel <item>` takes back
/// an item it offers.
pub fn made(
    command: &str,
    rest: &[&str],
    seed: &Seed,
    reader: &Reader,
    ledger: &Ledger,
) -> io::Result<(Tx, u64, Paid)> {
    let Plan { act, moves: (coin, asset), paid, fee } = planned(command, rest, ledger)?;
    let (what, height) = (described(&asset), ledger.end.height);
    let none = || Error::other("the coins do not make this payment");
    let (does, tx, to, value) = match act {
        Act::Give(to) => {
            let given = given((seed, reader, ledger), (&coin, &asset), (&to, 0))?;
            say(&format!("gives {what} to {}, for a fee of {}", t_text(&to), coins(given.0.fee)));
            return Ok(given);
        }
        Act::Offer(offer, file) => {
            let change = (reader.fresh(seed, ledger)?, fee, height);
            let tx = offer.makes(seed, (&coin, asset), &paid, change, *random()?).ok_or_else(none)?;
            if file != "-" {
                let lot = Lot::of(&tx, &offer.seller, &offer.key).ok_or_else(none)?;
                std::fs::File::create_new(file)?.write_all(lot.text().as_bytes())?;
            }
            (format!("offers {what} for {} NLZ", coins(offer.price)), tx, offer.at(), coin.value)
        }
        Act::Buy(lot) => {
            let (tx, Offer { seller, price, .. }) = (lot.takes(bought(&lot, ledger)?, false, height), lot.offer);
            let tx = taken(seed, tx, &paid, (reader.fresh(seed, ledger)?, fee), *random()?).ok_or_else(none)?;
            (format!("buys {what} for {} NLZ", coins(price)), tx, seller, price)
        }
        Act::Cancel(lot) => {
            let home = home(ledger)?;
            let (tx, change) = (lot.takes(home, true, height), reader.fresh(seed, ledger)?);
            let tx = taken(seed, tx, &paid, (change, fee), *random()?).ok_or_else(none)?;
            (format!("takes back {what}"), tx, home, 0)
        }
    };
    say(&format!("{does}, for a fee of {}", coins(tx.fee)));
    Ok(open(tx, &to, value))
}

fn planned<'a>(command: &str, rest: &[&'a str], ledger: &Ledger) -> io::Result<Plan<'a>> {
    let height = ledger.end.height;
    // An item's own coin is signed for; an offer's is let go by its contract, whose call takes bytes in its place.
    let (act, coin, asset, signs, beside, more) = match (command, rest) {
        ("item-give", [item, to]) => {
            let (coin, asset) = held(ledger, item)?;
            (Act::Give(t_address(to)?), coin.clone(), asset.clone(), true, carrying(asset, height), 0)
        }
        ("offer-make", [item, price, file, buyer @ ..]) if buyer.len() < 2 => {
            let (coin, asset) = held(ledger, item)?;
            let buyer = buyer.first().map(|buyer| t_address(buyer)).transpose()?;
            let offer = ledger.offer(open_units(price)?, buyer).ok_or(ErrorKind::InvalidData)?;
            let told = usize::from(buyer.is_some());
            let beside = carrying(asset, height) + tx::open_bytes(0, 0, told, height);
            (Act::Offer(offer, file), coin.clone(), asset.clone(), true, beside, tx::LEAST * told as u64)
        }
        ("offer-buy", [given]) => {
            let lot = read(given)?;
            let home = bought(&lot, ledger)?;
            if ledger.gone.iter().any(|(_, coin)| *coin == (lot.coin.tx, lot.coin.index)) {
                return Err(Error::other("the offer is gone: what it offered was sold or taken back"));
            }
            named(ledger, [(&lot.coin, ())].into_iter(), &super::items::code(&lot.coin))?;
            let beside = lot.takes(home, false, height).transparent();
            let (coin, asset, price) = (lot.coin.clone(), lot.asset.clone(), lot.offer.price);
            (Act::Buy(lot), coin, asset, false, beside, price)
        }
        ("offer-cancel", [item]) => {
            let lot = named(ledger, ledger.offers.iter().map(|lot| (&lot.coin, lot)), item)?.1.clone();
            let beside = lot.takes(home(ledger)?, true, height).transparent() + tx::open_bytes(0, 0, 1, height);
            let (coin, asset) = (lot.coin.clone(), lot.asset.clone());
            (Act::Cancel(lot), coin, asset, false, beside, 0)
        }
        _ => return super::usage(),
    };
    let loose: Vec<Public> = ledger.loose().cloned().collect();
    let held = if signs { std::slice::from_ref(&coin) } else { &[] };
    let (paid, fee) = paying(ledger, &loose, held, (beside, matches!(act, Act::Buy(_))), more)?;
    Ok(Plan { act, moves: (coin, asset), paid, fee })
}

/// The wallet's public address that sells, and that what it takes back, or buys for no address named, comes to.
fn home(ledger: &Ledger) -> io::Result<TAddr> {
    Ok(*ledger.t_addrs.first().ok_or(ErrorKind::InvalidData)?)
}

/// Where what `lot` offers comes to when this wallet buys it: the address it is offered to, if it is to one.
fn bought(lot: &Lot, ledger: &Ledger) -> io::Result<TAddr> {
    let Some(buyer) = lot.offer.buyer else { return home(ledger) };
    let ours = ledger.given_out(&buyer).then_some(buyer);
    ours.ok_or_else(|| Error::other("the offer is to another buyer"))
}

/// The offer whose text is `given`, or in the file `given` names.
fn read(given: &str) -> io::Result<Lot> {
    let lot = match Lot::parse(given) {
        Some(lot) => Some(lot),
        None => Lot::parse(&std::fs::read_to_string(given)?),
    };
    lot.ok_or_else(|| Error::other("the offer cannot be read: it is of another network, or not whole"))
}

#[cfg(test)]
mod tests {
    use super::super::items::{Traded, code, made as traded};
    use super::super::tests::folder;
    use super::*;
    use std::path::Path;
    use std::sync::Mutex;
    use wallet::{Sites, Viewer};

    const SELLER: Seed = [3; 32];
    const BUYER: Seed = [4; 32];

    fn boat() -> Asset {
        Asset::Object { issuer: [9; keys::T_ADDR], marks: 0, data: vec![128, 1, 2] }
    }

    /// The wallet of `seed` with a plain coin of `value` at its address 0, and what reads its chain.
    fn wallet_of(seed: &Seed, value: u64) -> (Reader, Ledger) {
        let mut ledger = Ledger::new(Viewer::new(seed, 1));
        ledger.t_addrs = vec![keys::t_address(&keys::transparent(seed, 0))];
        ledger.public = vec![Public { tx: [seed[0]; 64], index: 0, address: 0, value }];
        let key = wallet::store_key(seed);
        let (viewer, t_addrs) = (Viewer::new(seed, 1), ledger.t_addrs.clone());
        (Reader { key, viewer, t_addrs, change: Mutex::new((vec![], 0)), sites: Sites::default() }, ledger)
    }

    /// The transaction `command` makes for the wallet of `seed`, at the fee [`fee`] gave for it, or why there is none.
    fn runs(command: &str, rest: &[&str], seed: &Seed, of: &(Reader, Ledger)) -> Result<Tx, String> {
        let cost = fee(command, rest, &of.1);
        let made = traded(command, rest, seed, (&of.0, Path::new("")), &of.1).map_err(|e| e.to_string())?;
        let Traded::Open(made) = made else { panic!("a payment in the open") };
        let (tx, _, paid) = made.into_iter().next().unwrap();
        assert_eq!((cost.unwrap(), paid.fee), (tx.fee, tx.fee));
        assert!(tx.fee >= tx.floor(), "{command}: {} under {}", tx.fee, tx.floor());
        Ok(tx)
    }

    /// Where `tx` puts the boat: the address and the coins under it.
    fn lies(tx: &Tx) -> (TAddr, u64) {
        let [(at, asset)] = &tx.carried[..] else { panic!("one thing") };
        assert_eq!(asset, &boat());
        let out = &tx.t_outputs[usize::from(*at)];
        (out.t_addr, out.value)
    }

    #[test]
    fn an_item_is_given_offered_bought_and_taken_back_by_the_commands() {
        let folder = folder("coin-wallet-offers");
        let named = |name: &str| folder.join(name).to_str().unwrap().to_owned();
        let (mut seller, mut buyer) = (wallet_of(&SELLER, 10_000_000), wallet_of(&BUYER, 100_000_000));
        let coin = Public { tx: [7; 64], index: 1, address: 0, value: boat().deposit() };
        seller.1.items = vec![(coin.clone(), boat())];
        let (item, home) = (code(&coin), |of: &(Reader, Ledger)| of.1.t_addrs[0]);
        let (open, to) = (named("open"), named("buyer"));
        std::fs::write(&to, t_text(&home(&buyer))).unwrap();

        let given = runs("item-give", &[&item, &to], &SELLER, &seller).unwrap();
        assert_eq!(lies(&given), (home(&buyer), coin.value));

        let offered = runs("offer-make", &[&item, "0.5", &open], &SELLER, &seller).unwrap();
        let lot = read(&open).unwrap();
        assert_eq!((lot.offer.seller, lot.offer.price, lot.offer.buyer), (home(&seller), 50_000_000, None));
        assert_eq!((lot.coin.tx, lies(&offered)), (offered.id(), (lot.offer.at(), coin.value)));
        assert!(runs("offer-make", &[&item, "0.6", &open], &SELLER, &seller).is_err());
        assert_eq!(read(&open).unwrap(), lot, "a file that is there is kept");
        assert!(runs("offer-make", &[&item, "0.00000001", "-"], &SELLER, &seller).err().unwrap().contains("at least"));

        let bought = runs("offer-buy", &[&open], &BUYER, &buyer).unwrap();
        assert_eq!(lies(&bought), (home(&buyer), coin.value));
        assert_eq!((bought.t_outputs[1].t_addr, bought.t_outputs[1].value), (home(&seller), 50_000_000));
        assert_eq!(runs("offer-buy", &[&lot.text()], &BUYER, &buyer).unwrap().t_outputs.len(), 3, "its text as well");
        assert_eq!(runs("offer-buy", &[&open], &SELLER, &seller).err().unwrap(), "too little");
        // Every coin that pays has an output of its own before the price, so 20 that hold too little for theirs take one more.
        let coins = |count: u8, value| -> Vec<_> {
            (0..count).map(|of| Public { tx: [20 + of; 64], index: 0, address: 0, value }).collect()
        };
        let one = std::mem::replace(&mut buyer.1.public, coins(20, 2_505_000));
        let of_20 = runs("offer-buy", &[&open], &BUYER, &buyer).unwrap();
        assert_eq!((of_20.t_inputs.len(), of_20.t_outputs.len(), of_20.carried[0].0), (21, 22, 21));
        assert_eq!((of_20.t_outputs[20].t_addr, of_20.t_outputs[20].value), (home(&seller), 50_000_000));
        buyer.1.public = coins(21, (50_000_000 + of_20.fee + 19_500).div_ceil(20));
        assert_eq!(runs("offer-buy", &[&open], &BUYER, &buyer).unwrap().t_outputs.len(), 23);
        buyer.1.public = one;
        buyer.1.sent.push(wallet::Sent::of(&bought, 0));
        assert!(runs("offer-buy", &[&open], &BUYER, &buyer).err().unwrap().contains("on its way"), "bought once");

        buyer.1.sent.clear();
        buyer.1.gone = vec![(9, (lot.coin.tx, 1)), (9, (lot.coin.tx, 0))];
        assert!(runs("offer-buy", &[&open], &BUYER, &buyer).err().unwrap().starts_with("the offer is gone"));
        buyer.1.gone.pop();
        assert!(runs("offer-buy", &[&open], &BUYER, &buyer).is_ok(), "another coin of it is");

        let alone = runs("offer-make", &[&item, "0.05", "-", &to], &SELLER, &seller).unwrap();
        assert_eq!((alone.t_outputs[1].t_addr, alone.t_outputs[1].value), (home(&buyer), tx::LEAST));
        let theirs = Lot::of(&alone, &lot.offer.seller, &lot.offer.key).unwrap();
        assert_eq!(
            runs("offer-buy", &[&theirs.text()], &SELLER, &seller).err().unwrap(),
            "the offer is to another buyer"
        );
        buyer.1.t_addrs.insert(0, [6; keys::T_ADDR]);
        assert_eq!(lies(&runs("offer-buy", &[&theirs.text()], &BUYER, &buyer).unwrap()).0, buyer.1.t_addrs[1]);
        assert!(runs("offer-cancel", &[&code(&lot.coin)], &SELLER, &seller).err().unwrap().contains("no one item"));
        seller.1.offers = vec![lot, theirs];
        for lot in &seller.1.offers {
            let back = runs("offer-cancel", &[&code(&lot.coin)], &SELLER, &seller).unwrap();
            assert_eq!(lies(&back), (home(&seller), coin.value));
        }
        // As many coins as it takes and no more: a buyer's hold the price, the fee and an output for each of them.
        let price = 50_000_000;
        for count in 3..=24 {
            let mut buys = |held: Vec<Public>| {
                buyer.1.public = held;
                runs("offer-buy", &[&open], &BUYER, &buyer).map(|tx| (tx.t_inputs.len() - 1, tx.fee))
            };
            let (fee, each) = (buys(coins(count, 50_100_000 / u64::from(count))).unwrap().1, u64::from(count) - 1);
            // All but the last hold what is asked but for 5,000, and the last holds that.
            let rest = price + fee + tx::LEAST * u64::from(count) - 5_000;
            let mut held = coins(count + 1, rest / each);
            held[0].value += rest % each;
            (held[usize::from(count) - 1].value, held[usize::from(count)].value) = (5_000, 5_000);
            assert_eq!(buys(held[..usize::from(count)].to_vec()), Ok((usize::from(count), fee)));
            held[0].value += 999;
            assert_eq!(
                buys(held[..usize::from(count)].to_vec()),
                Ok((usize::from(count), fee)),
                "its outputs hold the rest"
            );
            held[0].value -= 1_000;
            assert_eq!(buys(held[..usize::from(count)].to_vec()), Err("too little".into()), "{count} coins");
            assert_eq!(buys(held).unwrap().0, usize::from(count) + 1, "one more pays");
        }
        for rest in [&["item-give", &item, &to][..], &["offer-make", &item, "0.05", "-", &to]] {
            seller.1.public = coins(1, 1_000_000);
            let fee = runs(rest[0], &rest[1..], &SELLER, &seller).unwrap().fee;
            let told = if rest.len() > 3 { tx::LEAST } else { 0 };
            let mut pays = |value| {
                seller.1.public = coins(1, value);
                runs(rest[0], &rest[1..], &SELLER, &seller).map(|tx| tx.fee)
            };
            assert_eq!((pays(fee + told), pays(fee + told - 1)), (Ok(fee), Err("too little".into())));
            assert_eq!(pays(fee + told + 999), Ok(fee + 999), "the rest goes to the fee, and the fee shown says so");
        }
        // What a thing says goes into the transaction, and the fee counts it: these coins alone would take 12,000.
        seller.1.public = coins(12, 1_085);
        seller.1.items[0].1 = Asset::Object { issuer: [9; keys::T_ADDR], marks: 0, data: vec![128; tx::asset::DATA] };
        let of = (&seller.0, Path::new(""));
        let Ok(Traded::Open(made)) = traded("offer-make", &[&item, "0.05", "-"], &SELLER, of, &seller.1) else {
            panic!("an offer")
        };
        let (tx, ..) = &made[0];
        assert_eq!((tx.t_inputs.len(), tx.floor(), tx.fee), (13, 13_000, 13_020));
        std::fs::remove_dir_all(&folder).unwrap();
    }
}
