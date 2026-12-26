//! The commands of a trade of a token or an object for a private payment (`wallet::trade`): the buyer's payment
//! (`item-buy`), the seller's lock of the item for it (`item-sell`), the item taken with the secret (`item-claim`),
//! the payment taken with the secret that claim showed (`item-take`), each side's refund (`item-refund`), and the
//! wallet's tokens, objects, offers and trades (`item-list`).

use super::multi::{described, unplaced};
use super::swap::{MARGIN, Made, claim};
use super::{
    Part, Reader, address, listed, nfts, number, payee, random, release::hex, say, short, stamp, t_address, units,
    unmined,
};
use keys::Seed;
use note::Thing;
use std::io::{self, Error, ErrorKind};
use std::path::Path;
use tx::{Asset, TOutput, Tx};
use wallet::trade::{GAP, Lock, Trade, claim_fee, memo, unlocked};
use wallet::{Ledger, Paid, Passing, Public, Swap, coins};

/// The commands that pass on a token or an object through the private balance.
pub const PRIVATE: [&str; 6] = ["item-shield", "item-pay", "item-unshield", "sale-make", "sale-buy", "sale-cancel"];

/// A token or an object moved by one transaction: the payment, the sale it is put up for, where it goes and the memo.
pub type Moved<'a> = (Part<'a>, (Option<Swap>, Passing), [u8; note::MEMO]);

/// What a command of a swap, an escrow or a trade makes: a shielded payment, which `send` proves, or transactions in
/// the open, signed.
pub enum Traded<'a> {
    /// The payees, the locked note spent and the swap, as `swap::made` gives them.
    Note(Box<Made<'a>>),
    /// Each transaction with its stamp and what lists it.
    Open(Vec<(Tx, u64, Paid)>),
    /// A token or an object into the pool, to a private address, up for sale or out of the pool.
    Thing(Box<Moved<'a>>),
    /// The purchase of what is offered.
    Bought(Box<wallet::sale::Offer>),
}

/// `item-buy <seller's address file> <seller's public address file> <amount> <blocks>` pays the seller a note
/// locked to a secret the words make again, this wallet's again `blocks` from now, its memo naming this wallet's public
/// address 0 to take the item and the seller's to take it back; `item-sell <place> <item>` locks the item for the
/// payment at that place; `item-claim <place>` takes the item locked for it with the secret; `item-take <place>`
/// takes the payment with the secret the claim showed; `item-refund <place>` takes back the payment from its height,
/// or the item from its own. An NFT is `nfts::made`'s, an item given away or offered in the open `offers::made`'s, and
/// any other command `passing`'s.
pub fn made<'a>(
    command: &str,
    rest: &[&str],
    seed: &Seed,
    (reader, store): (&Reader, &Path),
    ledger: &'a Ledger,
) -> io::Result<Traded<'a>> {
    let now = ledger.end.height;
    match (command, rest) {
        ("item-buy", [seller, public, amount, blocks]) => {
            let blocks = number(blocks)?;
            // The item is locked until `GAP` blocks before the payment, and its claim needs `MARGIN` blocks besides.
            let least = GAP + MARGIN;
            if blocks <= least {
                return Err(Error::other(format!(
                    "a trade is held for more than {least} blocks, so it can be claimed"
                )));
            }
            let to = *ledger.t_addrs.first().ok_or(ErrorKind::InvalidData)?;
            let (from, height) = (t_address(public)?, now.saturating_add(blocks));
            let until = height - GAP;
            println!("locked for the seller; the item is to be locked to this wallet until block {until}");
            println!("this wallet's again from block {height} if the seller does not sell");
            let to = vec![(address(seller)?, units(amount)?, memo(&to, &from))];
            Ok(Traded::Note(Box::new((to, None, Some(Swap::Trade { height })))))
        }
        ("item-sell", [place, item]) => {
            let trade = traded(ledger, place, false)?.0;
            // The buyer claims below the height; a lock with no time for that is taken back, at a cost.
            if now.saturating_add(MARGIN) >= trade.until() {
                return Err(Error::other(format!(
                    "the item would be this wallet's again from block {}, too soon for the buyer to claim it",
                    trade.until()
                )));
            }
            let (coin, asset) = held(ledger, item)?;
            let more = claim_fee(Some(asset), now, ledger.scale()).ok_or(ErrorKind::InvalidData)?;
            let given = given((seed, reader, ledger), (coin, asset), (&trade.at(), more))?;
            let (what, until) = (described(asset), trade.until());
            println!("locks {what} for the buyer until block {until}, and {} NLZ for its claim", coins(more));
            Ok(Traded::Open(vec![given]))
        }
        ("item-claim", [place]) => {
            let (trade, secret) = traded(ledger, place, true)?;
            // The claim shows the secret, which pays the seller: a lock that carries nothing is no item.
            let lock = locked(ledger, &trade).filter(|lock| lock.asset.is_some());
            let lock = lock.ok_or_else(|| Error::other("the seller has not locked a token or an object for it yet"))?;
            // The claim shows the secret: one mined too late gives the seller the item back and the payment too.
            if now.saturating_add(MARGIN) >= trade.until() {
                return Err(Error::other(format!(
                    "the seller may take the item back from block {}, too near to claim it safely; not claimed",
                    trade.until()
                )));
            }
            let secret = secret.ok_or(ErrorKind::InvalidData)?;
            Ok(Traded::Open(vec![unlock(seed, ledger, lock, Ok(*secret))?]))
        }
        ("item-take", [place]) => {
            let secret = traded(ledger, place, false)?.1;
            let secret =
                secret.ok_or_else(|| Error::other("the buyer has not taken the item; its claim shows the secret"));
            let secret = secret?;
            Ok(Traded::Note(Box::new(claim(ledger, place, *secret)?)))
        }
        ("nft-make", rest) => {
            let made = nfts::made(rest, seed, ledger)?;
            nfts::anew(&made.0, ledger, &unmined(&reader.key, store))?;
            Ok(Traded::Open(vec![made]))
        }
        (command, rest) if super::offers::COMMANDS.contains(&command) => {
            Ok(Traded::Open(vec![super::offers::made(command, rest, seed, reader, ledger)?]))
        }
        (command, rest) if super::sales::COMMANDS.contains(&command) => {
            super::sales::made(command, rest, keys::address(seed, 0), ledger)
        }
        ("item-refund", [place]) => {
            let at = number(place)?;
            let sold = ledger.locks.iter().find(|lock| lock.trade.place == at && !lock.trade.buyer);
            match sold {
                Some(lock) if now < lock.trade.until() => {
                    Err(Error::other(format!("the item is this wallet's again from block {}", lock.trade.until())))
                }
                Some(lock) => Ok(Traded::Open(vec![unlock(seed, ledger, lock, Err(lock.trade.lock))?])),
                None => {
                    traded(ledger, place, true)?;
                    Ok(Traded::Note(Box::new(super::swap::made("swap-refund", &[*place], ledger)?)))
                }
            }
        }
        _ => passing(command, rest, ledger),
    }
}

/// The fee of one of [`PRIVATE`], as it would be now, for the wallet whose address 0 is `own`.
pub fn fee(command: &str, rest: &[&str], own: keys::Address, ledger: &Ledger) -> io::Result<u64> {
    let sells = super::sales::COMMANDS.contains(&command);
    match if sells { super::sales::made(command, rest, own, ledger)? } else { passing(command, rest, ledger)? } {
        Traded::Thing(made) => Ok(made.0.fee),
        Traded::Bought(offer) => super::sales::fee(ledger, &offer),
        _ => super::usage(),
    }
}

/// `item-shield <item>` takes a token or an object into the private balance; `item-pay <place> <address file> [amount
/// [memo]]` pays what the note at `place` holds, or a part of it, to a private address; `item-unshield <place> <public
/// address file> [amount]` takes it into the open. A command of a swap or an escrow is `swap::made`'s.
fn passing<'a>(command: &str, rest: &[&str], ledger: &'a Ledger) -> io::Result<Traded<'a>> {
    let now = ledger.end.height;
    match (command, rest) {
        ("item-shield", [item]) => {
            let (coin, asset) = held(ledger, item)?;
            if asset.marks() != 0 {
                return Err(Error::other("its issuer keeps it in the open"));
            }
            let open = tx::open_bytes(1, 1, 0, now) + bytes(asset);
            let fee = wallet::spread(0, coin.value, open, ledger.scale()).map(|fee| fee.max(asset.deposit()));
            let fee = fee.filter(|fee| *fee <= coin.value);
            let fee = fee.ok_or_else(|| Error::other("the coin that holds it is worth less than the fee now"))?;
            say(&format!("into the private balance: {}", described(asset)));
            let (public, amount) = (vec![coin.clone()], coin.value - fee);
            let part = Part { coins: vec![], public, to: vec![], t_to: vec![], fee, amount };
            Ok(Traded::Thing(Box::new((part, (None, Passing::Entering(asset.clone())), [0; note::MEMO]))))
        }
        ("item-pay", [place, file, rest @ ..]) if rest.len() <= 2 => {
            let asset = held_privately(ledger, place, rest.first().copied())?;
            // Its new owner may have no coins: with these it can be taken into the open, or paid on many times, each
            // time with what is left of them.
            let most = coins(asset.deposit() + tx::asset::DEPOSIT);
            let (address, most, memo) = payee(file, &most, rest.get(1).copied().unwrap_or_default())?;
            let (notes, fee, value) = holding(ledger, place, &asset, (1, most, 0))?;
            say(&format!("pays {}", described(&asset)));
            let to = vec![(address, value, memo)];
            let part = Part { coins: notes, public: vec![], to, t_to: vec![], fee, amount: value };
            Ok(Traded::Thing(Box::new((part, (None, Passing::Paid(asset.amount())), memo))))
        }
        ("item-unshield", [place, file, rest @ ..]) if rest.len() <= 1 => {
            let asset = held_privately(ledger, place, rest.first().copied())?;
            let (value, t_addr) = (asset.deposit(), t_address(file)?);
            let open = tx::open_bytes(0, 0, 1, now) + bytes(&asset);
            let (notes, fee, paid) = holding(ledger, place, &asset, (0, value, open))?;
            if paid < value {
                return Err(Error::other("too little in the private balance for its deposit and the fee"));
            }
            say(&format!("into the open: {}", described(&asset)));
            let t_to = vec![TOutput { value, t_addr }];
            let part = Part { coins: notes, public: vec![], to: vec![], t_to, fee, amount: value };
            Ok(Traded::Thing(Box::new((part, (None, Passing::Leaving(asset)), [0; note::MEMO]))))
        }
        _ => Ok(Traded::Note(Box::new(super::swap::made(command, rest, ledger)?))),
    }
}

/// The public bytes that `asset` adds to the transaction that carries it alone.
fn bytes(asset: &Asset) -> usize {
    1 + 2 + 2 + asset.encode().len()
}

/// What the note at `place` holds beside its coins, in the amount `text` gives, or all of the note's.
pub fn held_privately(ledger: &Ledger, place: &str, text: Option<&str>) -> io::Result<Asset> {
    let at = number(place)?;
    let (_, form) = ledger
        .things()
        .find(|(coin, _)| coin.position == at)
        .ok_or_else(|| Error::other("no note at that place holds a token or an object: see item-list"))?;
    let form = form.ok_or_else(|| Error::other("what that note holds is not known yet: try again later"))?;
    match (form, text) {
        (Asset::Token(token, _), Some(text)) => {
            let amount = unplaced(text, token.places).filter(|amount| *amount > 0);
            Ok(Asset::Token(token, amount.ok_or_else(|| Error::other("not an amount of that token"))?))
        }
        // So a memo written in the amount's place is not dropped.
        (Asset::Object { .. }, Some(text)) if text != "1" => Err(Error::other("an object goes whole: its amount is 1")),
        (form, _) => Ok(form),
    }
}

/// The wallet's notes that pay `asset`, held by the one at `place`, with the fee and the coins they pay beside it
/// (`wallet::holding`).
pub fn holding<'a>(
    ledger: &'a Ledger,
    place: &str,
    asset: &Asset,
    paying: (usize, u64, usize),
) -> io::Result<(Vec<wallet::Spent<'a>>, u64, u64)> {
    wallet::holding(ledger.free(), (number(place)?, asset.amount()), paying, ledger.scale())
        .ok_or_else(|| Error::other("too little of it, or too few coins in the private balance for the fee"))
}

/// What a note holds beside its coins, in words, by the `form` a wallet knows of it or none.
pub fn noted(thing: &Thing, form: Option<Asset>) -> String {
    match form {
        Some(Asset::Token(token, _)) => described(&Asset::Token(token, thing.amount)),
        // Objects alike in every byte are one thing, so a note may hold more than one of it.
        Some(object) if thing.amount > 1 => format!("{} times {}", thing.amount, described(&object)),
        Some(object) => described(&object),
        None => format!("{} of a token or an object not known here", thing.amount),
    }
}

/// Prints the wallet's tokens and objects, each in the open with the code `item-sell` names it by, those in its notes
/// by their notes' places, those it offers, and its trades.
pub fn list(ledger: &Ledger) {
    for (coin, form) in ledger.things() {
        let what = noted(&coin.note.thing, form);
        let price = ledger.sales().find(|(sale, _)| sale.nullifier == coin.nullifier).map(|(_, price)| price);
        let sale = price.map_or_default(|price| format!(", for sale for {} NLZ", coins(price)));
        println!("private at {}: {what}, in a note of {} NLZ{sale}", coin.position, coins(coin.note.value));
    }
    for (coin, asset) in &ledger.items {
        println!("item {}: {}, in a coin of {} NLZ", code(coin), described(asset), coins(coin.value));
    }
    for lot in &ledger.offers {
        let to = lot.offer.buyer.map_or_else(String::new, |buyer| format!(" to {} alone", wallet::t_text(&buyer)));
        println!("offered {}: {}{to}, for {} NLZ", code(&lot.coin), described(&lot.asset), coins(lot.offer.price));
    }
    for trade in ledger.trades() {
        let (side, place) = (if trade.buyer { "bought" } else { "sold" }, trade.place);
        let lock = wallet::lock_text('k', &trade.lock);
        println!("trade at {place}: {side} for {} NLZ, lock {lock}", coins(trade.value));
        let (until, height) = (trade.until(), trade.height);
        println!("  the item the buyer's below block {until}, the payment the buyer's again from block {height}");
        if let Some(lock) = locked(ledger, &trade) {
            let what = lock.asset.as_ref().map_or_else(|| "nothing".to_owned(), described);
            println!("  locked: {what}");
        }
        if !trade.buyer && ledger.trade_at(place).is_some_and(|(_, secret)| secret.is_some()) {
            println!("  the buyer took the item: item-take {place}");
        }
    }
    // A sold item whose payment the buyer took back stays locked until the seller takes it back.
    let gone = ledger.locks.iter().filter(|lock| !lock.trade.buyer && ledger.trade_at(lock.trade.place).is_none());
    for lock in gone {
        let what = lock.asset.as_ref().map_or_else(|| "nothing".to_owned(), described);
        let (place, until) = (lock.trade.place, lock.trade.until());
        println!("locked for a trade at {place} that ended: {what}, this wallet's from block {until}");
    }
}

/// The trade at `place` and its secret, if this wallet is its buyer as `buyer` says.
fn traded(ledger: &Ledger, place: &str, buyer: bool) -> io::Result<(Trade, Option<zeroize::Zeroizing<[u8; 32]>>)> {
    let found = ledger.trade_at(number(place)?).filter(|(trade, _)| trade.buyer == buyer);
    let side = if buyer { "paid by" } else { "paid to" };
    found.ok_or_else(|| Error::other(format!("no trade's payment {side} this wallet at that place")))
}

/// The coin locked for `trade` that carries something, or else any.
fn locked<'a>(ledger: &'a Ledger, trade: &Trade) -> Option<&'a Lock> {
    let ours = ledger.locks.iter().filter(|lock| lock.trade.place == trade.place && lock.trade.lock == trade.lock);
    let mut ours = ours.collect::<Vec<_>>();
    ours.sort_by_key(|lock| lock.asset.is_none());
    ours.first().copied()
}

/// The transaction that gives what the wallet's `coin` carries to `to`, with `more` beside what the coin holds.
pub fn given(
    (seed, reader, ledger): (&Seed, &Reader, &Ledger),
    (coin, asset): (&Public, &Asset),
    (to, more): (&keys::TAddr, u64),
) -> io::Result<(Tx, u64, Paid)> {
    let loose: Vec<Public> = ledger.loose().cloned().collect();
    let beside = carrying(asset, ledger.end.height);
    let (paying, fee) = paying(ledger, &loose, std::slice::from_ref(coin), (beside, false), more)?;
    let value = coin.value.checked_add(more).ok_or(ErrorKind::InvalidData)?;
    let (made, change) = (TOutput { value, t_addr: *to }, reader.fresh(seed, ledger)?);
    let given =
        wallet::give(seed, (coin, asset.clone()), &paying, (made, change), (fee, ledger.end.height), *random()?);
    Ok(open(given.ok_or_else(|| Error::other("the coins do not make this payment"))?, to, value))
}

/// The claim or the refund of `lock`, to this wallet's address in its trade.
fn unlock(
    seed: &Seed,
    ledger: &Ledger,
    lock: &Lock,
    secret: Result<[u8; 32], [u8; 32]>,
) -> io::Result<(Tx, u64, Paid)> {
    let now = ledger.end.height;
    let fee = claim_fee(lock.asset.as_ref(), now, ledger.scale()).ok_or(ErrorKind::InvalidData)?;
    let least = lock.asset.as_ref().map_or(tx::LEAST, Asset::deposit);
    if lock.coin.value.checked_sub(fee).is_none_or(|left| left < least) {
        return Err(Error::other("the locked coin holds too little for the fee of taking it"));
    }
    let to = *ledger.t_addrs.get(lock.coin.address as usize).ok_or(ErrorKind::InvalidData)?;
    let tx = unlocked(seed, lock, secret, (to, fee, now), *random()?).ok_or(ErrorKind::InvalidData)?;
    if let Some(asset) = &lock.asset {
        println!("takes {}", described(asset));
    }
    Ok(open(tx, &to, lock.coin.value - fee))
}

/// Those of the plain coins `loose` that pay `more` and the fee of a transaction that spends `held` too
/// ([`wallet::gather_beside`]), and the fee.
pub fn paying(
    ledger: &Ledger,
    loose: &[Public],
    held: &[Public],
    beside: (usize, bool),
    more: u64,
) -> io::Result<(Vec<Public>, u64)> {
    let gathered = wallet::gather_beside(loose, held, beside, more, ledger.end.height, ledger.scale());
    gathered.ok_or_else(|| short(ledger))
}

/// The bytes of two outputs, the first of which carries `asset`, in the block at `height`.
pub fn carrying(asset: &Asset, height: u64) -> usize {
    tx::open_bytes(0, 0, 2, height) + bytes(asset)
}

/// The wallet's token or object whose code is `code`, as `item-list` shows it.
pub fn held<'a>(ledger: &'a Ledger, code: &str) -> io::Result<(&'a Public, &'a Asset)> {
    named(ledger, ledger.items.iter().map(|(coin, asset)| (coin, asset)), code)
}

/// The one of `all` whose coin's code is `code`, if no payment on its way spends it.
pub fn named<'a, T>(
    ledger: &Ledger,
    all: impl Iterator<Item = (&'a Public, T)>,
    code: &str,
) -> io::Result<(&'a Public, T)> {
    let mut found = all.filter(|(coin, _)| self::code(coin) == code);
    match (found.next(), found.next()) {
        (Some((coin, _)), None) if !ledger.unsent(&coin.mark()) => {
            Err(Error::other("the item is in a payment on its way: wait until that is mined, or cancel it"))
        }
        (Some(one), None) => Ok(one),
        _ => Err(Error::other("no one item of this wallet has that code: see item-list")),
    }
}

/// What names a coin: the first 8 bytes of its transaction's ID, in hex, and its place there.
pub fn code(coin: &Public) -> String {
    format!("{}:{}", hex(&coin.tx[..8]), coin.index)
}

/// `tx` stamped, with what lists it: `value` paid in the open to `to`.
pub fn open(tx: Tx, to: &keys::TAddr, value: u64) -> (Tx, u64, Paid) {
    let (key, at, fee, nonce) = (tx.id(), tx.not_before, tx.fee, stamp(&tx));
    let paid = Paid { open: true, ..Paid::sent(key, listed(to), (value, fee, at), [0; note::MEMO]) };
    (tx, nonce, paid)
}
