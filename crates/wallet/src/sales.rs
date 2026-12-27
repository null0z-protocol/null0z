//! The commands of a private sale (`wallet::sale`): a token or an object of the private balance put up for a price
//! (`sale-make`), its offer as text once the chain holds it (`sale-file`) and what one offers (`sale-show`), the
//! purchase (`sale-buy`) and the item taken back (`sale-cancel`).

use super::items::{Traded, held_privately, holding};
use super::multi::described;
use super::{Part, Reader, number, paying, say, units};
use keys::Seed;
use std::io::{self, Error, ErrorKind, Write};
use std::net::TcpStream;
use std::path::Path;
use wallet::sale::Offer;
use wallet::{Coin, Ledger, Node, Passing, Spent, Swap, coins};
use zeroize::Zeroizing;

/// The commands here that send something.
pub const COMMANDS: [&str; 3] = ["sale-make", "sale-buy", "sale-cancel"];

/// `sale-make <place> <price> [amount]` puts what the note at `place` holds, or a part of it, up for the price;
/// `sale-buy <offer file>` pays the price and takes the item; `sale-cancel <place>` takes back an item for sale.
pub fn made<'a>(command: &str, rest: &[&str], own: keys::Address, ledger: &'a Ledger) -> io::Result<Traded<'a>> {
    let (place, amount, swap) = match (command, rest) {
        ("sale-make", [place, price, amount @ ..]) if amount.len() < 2 => {
            let price = Some(units(price)?).filter(|price| *price > 0);
            let price = price.ok_or_else(|| Error::other("a price is more than nothing"))?;
            (place, amount.first().copied(), Some(Swap::Sale { price }))
        }
        ("sale-cancel", [place]) => {
            for_sale(ledger, place)?;
            (place, None, None)
        }
        ("sale-buy", [given]) => return Ok(Traded::Bought(Box::new(read(given)?))),
        _ => return super::usage(),
    };
    let asset = held_privately(ledger, place, amount)?;
    // Whoever holds it next may have no coins: with these it can be taken into the open, or paid on.
    let most = asset.deposit() + tx::asset::DEPOSIT;
    let (notes, fee, value) = holding(ledger, place, &asset, (1, most, 0))?;
    match swap {
        Some(Swap::Sale { price }) => say(&format!("puts up {} for {} NLZ", described(&asset), coins(price))),
        _ => say(&format!("takes back {}", described(&asset))),
    }
    let to = vec![(own, value, [0; note::MEMO])];
    let part = Part { coins: notes, public: vec![], to, t_to: vec![], fee, amount: 0 };
    Ok(Traded::Thing(Box::new((part, (swap, Passing::Paid(asset.amount())), [0; note::MEMO]))))
}

/// The item of `offer` as the chain holds it, if this wallet can buy it.
fn there(ledger: &Ledger, offer: &Offer) -> io::Result<Coin> {
    let item = ledger.offered(offer);
    let item = item.ok_or_else(|| Error::other("the chain holds no such note: ask the seller for the offer again"))?;
    if ledger.sales().any(|(coin, _)| coin.nullifier == item.0.nullifier) {
        return Err(Error::other("the offer is this wallet's own"));
    }
    ledger.unsent(&item.0.nullifier).then_some(item).ok_or_else(|| Error::other("the item is in a payment on its way"))
}

/// The notes that pay the price of `offer`, its `item` among them, and the fee.
fn paid<'a>(ledger: &'a Ledger, item: &'a Coin, offer: &Offer) -> io::Result<(Vec<Spent<'a>>, u64)> {
    let notes = std::iter::once(item).chain(ledger.free());
    let notes = wallet::holding(notes, (item.0.position, offer.asset.amount()), (1, offer.price, 0), ledger.scale());
    let (notes, fee, _) = notes
        .filter(|(.., paid)| *paid == offer.price)
        .ok_or_else(|| Error::other("too little in the private balance for the price and the fee"))?;
    Ok((notes, fee))
}

/// The fee of buying what `offer` offers.
pub fn fee(ledger: &Ledger, offer: &Offer) -> io::Result<u64> {
    Ok(paid(ledger, &there(ledger, offer)?, offer)?.1)
}

/// Pays the price of `offer` and takes what it offers: the transaction's ID.
pub fn buy(
    seed: &Seed,
    reader: &Reader,
    store: &Path,
    (ledger, node, saved): (&Ledger, &mut Node<TcpStream>, Option<Zeroizing<Vec<u8>>>),
    offer: &Offer,
) -> io::Result<Vec<hash::Digest>> {
    let item = there(ledger, offer)?;
    let (notes, fee) = paid(ledger, &item, offer)?;
    say(&format!("buys {} for {} NLZ", described(&offer.asset), coins(offer.price)));
    let (price, place) = (offer.price, offer.place);
    let part = Part { coins: notes, public: vec![], to: vec![], t_to: vec![], fee, amount: price };
    super::know(&reader.key, store, vec![offer.asset.clone()])?;
    let bought = (Some(Swap::Buy { price, place }), None, None, None);
    let to = (place[0], [0; note::MEMO]);
    Ok(vec![paying((seed, reader, store), (ledger, node, saved), part, bought, to)?])
}

/// `sale-file <place> <offer file>` writes the offer of the note for sale at `place` into a new file.
pub fn write(ledger: &Ledger, place: &str, file: &str) -> io::Result<()> {
    for_sale(ledger, place)?;
    let offer = ledger.offer_of(number(place)?);
    let (offer, lacks) = offer.ok_or_else(|| Error::other("what that note holds is not known yet: try again later"))?;
    std::fs::File::create_new(file)?.write_all(offer.text().as_bytes())?;
    if lacks > 0 {
        println!("good until {lacks} more notes are on the chain; written again then, for as long as it is for sale");
    }
    Ok(())
}

/// `sale-show <offer file>` prints what the offer is of and its price.
pub fn show(given: &str) -> io::Result<()> {
    let Offer { price, asset, value, .. } = read(given)?;
    println!("{}, in a note of {} NLZ, for {} NLZ", described(&asset), coins(value), coins(price));
    Ok(())
}

/// Checks that this wallet has the note at `place` for sale.
fn for_sale(ledger: &Ledger, place: &str) -> io::Result<()> {
    let place = number(place)?;
    let sale = ledger.sales().any(|(coin, _)| coin.position == place);
    sale.then_some(()).ok_or_else(|| Error::other("no note for sale at that place: see item-list"))
}

/// The offer whose text is `given`, or in the file `given` names.
fn read(given: &str) -> io::Result<Offer> {
    let offer = match Offer::parse(given) {
        Some(offer) => Some(offer),
        None => Offer::parse(std::fs::read_to_string(given)?.trim()),
    };
    offer.ok_or_else(|| {
        Error::new(ErrorKind::InvalidData, "the offer cannot be read: it is of another network, or not whole")
    })
}
