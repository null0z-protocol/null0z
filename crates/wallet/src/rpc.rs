//! The calls an exchange makes of a Bitcoin wallet, under Bitcoin's names, for the transparent pool
//! (docs/exchanges.md): `wallet rpc <store> <node> <place>`, JSON-RPC over HTTP with the
//! cookie of the `rpc` crate, written to the store's name with `.cookie` after it. The words come on standard
//! input as for every command that spends. The wallet follows the node every `EVERY`, and again before it pays.
//!
//! `getnewaddress` (the next transparent address, the wallet's from then on), `getbalance [* [minconf]]`,
//! `getreceivedbyaddress <address> [minconf]`, `sendtoaddress <address> <amount>` (transparent coins, the
//! fewest of an address it needs, to a transparent or unified address; the change to an address never used),
//! `gettransaction <txid>` and `listtransactions [* [count [skip]]]`. Amounts are in NLZ; a block's hash is the
//! node's `getblockhash` of its `blockheight`, which counts blocks, as confirmations do, though relays make several in
//! one step of time or none. Provisional.

use crate::{Reader, chain};
use hash::Digest;
use keys::{Seed, TAddr};
use rpc::{Json, coins, quote};
use std::collections::HashMap;
use std::io::{self, Error, ErrorKind};
use std::net::{SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;
use tx::TOutput;
use wallet::{Ledger, Public};

/// How often the wallet follows the node between calls.
const EVERY: Duration = Duration::from_secs(10);

/// Answers an exchange at `place`, on this computer, for the wallet of `seed` and its `store`, following the node
/// at `node`.
///
/// # Errors
/// When `place` is not on this computer, the node gives no chain, a file beside the store cannot be read or
/// written, or the listener fails.
pub fn serve(seed: &Seed, store: &Path, node: &str, place: &str) -> io::Result<()> {
    let at: SocketAddr = place.parse().map_err(|_| Error::other("the place is address:port"))?;
    if !at.ip().is_loopback() {
        return Err(Error::other("the wallet answers on this computer only, at 127.0.0.1"));
    }
    let wallet = Wallet::open(seed, store, node)?;
    private(&wallet.cookie)?;
    let listener = TcpListener::bind(at)?;
    println!("answering at {at}, the cookie in {}", wallet.cookie.display());
    std::thread::scope(|scope| {
        scope.spawn(|| {
            loop {
                std::thread::sleep(EVERY);
                drop(wallet.follow());
            }
        });
        let secret = crate::random::<32>()?;
        Err(rpc::serve(&listener, &wallet.cookie, &secret, |method, params| wallet.called(method, params)))
    })
}

/// Whether the folder of `cookie`, which spends, is the user's own. On Unix the file is written for its owner alone
/// (`rpc::serve`). On Windows it takes its folder's permissions, and a folder outside the user's profile, as one under
/// `C:\` is, lets every account on the computer read it, so the wallet does not answer there.
fn private(cookie: &Path) -> io::Result<()> {
    if cfg!(windows) {
        let home = std::env::var_os("USERPROFILE").map(PathBuf::from).ok_or(ErrorKind::NotFound)?;
        let folder = cookie.parent().filter(|folder| !folder.as_os_str().is_empty()).unwrap_or(Path::new("."));
        if !std::fs::canonicalize(folder)?.starts_with(std::fs::canonicalize(home)?) {
            return Err(Error::other(
                "on Windows the store must be in a folder under your user folder (C:\\Users\\<you>), which other \
                 accounts cannot read: the cookie beside it spends",
            ));
        }
    }
    Ok(())
}

/// A payment `sendtoaddress` made, kept beside the store.
struct Sent {
    tx: Digest,
    to: TAddr,
    amount: u64,
    fee: u64,
    /// The height of the chain it was made on.
    at: u64,
    /// The coins it spent, which no other payment takes while it waits.
    coins: Vec<(Digest, u32)>,
}

/// The wallet as the calls see it.
struct Wallet<'a> {
    seed: &'a Seed,
    reader: Reader,
    store: &'a Path,
    node: &'a str,
    cookie: PathBuf,
    /// The wallet's transparent addresses, each at its index: those it watches.
    addrs: Mutex<Vec<TAddr>>,
    /// The chain as last followed. Following takes `view` only to put the new one in.
    view: Mutex<Ledger>,
    /// Held while the node is followed, so the store is written by one at a time.
    following: Mutex<()>,
    sent: Mutex<Vec<Sent>>,
}

impl<'a> Wallet<'a> {
    /// The wallet with every address it gave out, its payments, and the chain as the node has it now.
    fn open(seed: &'a Seed, store: &'a Path, node: &'a str) -> io::Result<Wallet<'a>> {
        let reader = Reader::new(seed, store);
        let (view, ..) = crate::whole(seed, &reader, store, node, false)?;
        let mut addrs = view.t_addrs.clone();
        let given = kept(store, "issued", given, "the count of addresses given out", COUNT)?.unwrap_or(0);
        for index in addrs.len()..given {
            addrs.push(keys::t_address(&keys::transparent(seed, u32::try_from(index).map_err(Error::other)?)));
        }
        let unsealed = |sealed: &[u8]| read_sent(&wallet::stored(&reader.key, wallet::Kept::Withdrawals, sealed)?);
        let sent = kept(store, "withdrawals", unsealed, "the list of payments made", LIST)?.unwrap_or_default();
        let wallet = Wallet {
            seed,
            reader,
            store,
            node,
            cookie: beside(store, "cookie"),
            addrs: Mutex::new(addrs),
            view: Mutex::new(view),
            following: Mutex::new(()),
            sent: Mutex::new(sent),
        };
        wallet.follow()?;
        Ok(wallet)
    }

    /// Follows the node, watching every address given out, and keeps the chain it gives.
    fn follow(&self) -> io::Result<()> {
        let _one = lock(&self.following);
        let addrs = lock(&self.addrs).clone();
        let (view, mut node, _) = chain(&self.reader, self.store, self.node, &addrs, false)?;
        let again = crate::again(&self.reader.key, self.store, &view, (&mut node, self.node));
        *lock(&self.view) = view;
        again
    }

    /// The result of `method` with `params`, or Bitcoin's error code and why there is none.
    fn called(&self, method: Option<&str>, params: &Json) -> Result<String, (i32, String)> {
        let wrong = |code, why: &str| (code, why.to_owned());
        match method {
            Some("getnewaddress") => self.new_address().map_err(|e| wrong(-4, &e.to_string())),
            Some("sendtoaddress") => {
                let text = params.param(0).text().ok_or_else(|| wrong(-5, "Invalid address"))?;
                let to = tx::address::t_parse(text).or_else(|| tx::address::u_parse(text).map(|(t_addr, _)| t_addr));
                let to = to.ok_or_else(|| wrong(-5, "Invalid address"))?;
                let amount = rpc::units(params.param(1)).ok_or_else(|| wrong(-3, "Invalid amount"))?;
                if amount < tx::LEAST {
                    return Err(wrong(-4, "Transaction amount too small"));
                }
                self.pay(to, amount).map(|id| quote(&rpc::hex(&id)))
            }
            Some("gettransaction") => {
                let id = rpc::unhex(params.param(0)).and_then(|id| Digest::try_from(id).ok());
                self.transaction(&id.ok_or_else(|| wrong(-8, "a transaction id"))?)
                    .ok_or_else(|| wrong(-5, "Invalid or non-wallet transaction id"))
            }
            Some("listtransactions") => {
                let count = params.param(1).number().unwrap_or(10);
                let skip = params.param(2).number().unwrap_or(0);
                let listed = self.entries();
                let end = listed.len().saturating_sub(usize::try_from(skip).unwrap_or(usize::MAX));
                let start = end.saturating_sub(usize::try_from(count).unwrap_or(usize::MAX));
                Ok(format!("[{}]", listed[start..end].join(",")))
            }
            Some("getbalance") => {
                let least = params.param(1).number().unwrap_or(0);
                Ok(coins(self.spendable(least).iter().map(|coin| coin.value).sum()))
            }
            Some("getreceivedbyaddress") => {
                let text = params.param(0).text().ok_or_else(|| wrong(-5, "Invalid address"))?;
                let t_addr = tx::address::t_parse(text).ok_or_else(|| wrong(-5, "Invalid address"))?;
                let least = params.param(1).number().unwrap_or(1);
                let view = lock(&self.view);
                let index = view.t_addrs.iter().position(|own| *own == t_addr);
                let index = index.ok_or_else(|| wrong(-4, "Address not found in wallet"))?;
                let received = view
                    .moves
                    .iter()
                    .filter(|m| !m.spent && m.address as usize == index && view.depth(view.number_of(m)) >= least);
                Ok(coins(received.map(|m| m.value).sum()))
            }
            _ => Err(wrong(-32601, "Method not found")),
        }
    }

    /// The next transparent address, watched from now on, and the count given out kept beside the store.
    fn new_address(&self) -> io::Result<String> {
        let mut addrs = lock(&self.addrs);
        // After every address the store watches too: another program on the same store takes them from there.
        let index = u32::try_from(addrs.len().max(lock(&self.view).t_addrs.len())).map_err(Error::other)?;
        let t_addr = keys::t_address(&keys::transparent(self.seed, index));
        crate::replaced(self.store, "issued", (index + 1).to_string().as_bytes())?;
        addrs.push(t_addr);
        Ok(quote(&tx::address::t_text(&t_addr)))
    }

    /// The transparent coins at least `least` blocks deep that no waiting payment spends, largest first.
    fn spendable(&self, least: u64) -> Vec<Public> {
        let (view, sent) = (lock(&self.view), lock(&self.sent));
        // A payment holds its coins until they are spent, by it or another: it can be mined for as long as that.
        let waiting: Vec<(Digest, u32)> = sent.iter().flat_map(|sent| sent.coins.clone()).collect();
        let deep: HashMap<(Digest, u32), u64> =
            view.moves.iter().filter(|m| !m.spent).map(|m| ((m.tx, m.index), view.number_of(m))).collect();
        let mut coins: Vec<Public> = (view.loose())
            .filter(|coin| !waiting.contains(&(coin.tx, coin.index)))
            .filter(|coin| deep.get(&(coin.tx, coin.index)).is_none_or(|at| view.depth(*at) >= least))
            .cloned()
            .collect();
        coins.sort_by_key(|coin| std::cmp::Reverse(coin.value));
        coins
    }

    /// Pays `amount` to `to` from the transparent coins, with the change to an address never
    /// used: the transaction's ID once the node has it.
    fn pay(&self, to: TAddr, amount: u64) -> Result<Digest, (i32, String)> {
        let failed = |e: io::Error| (-4, e.to_string());
        let _one = lock(&self.following);
        let addrs = lock(&self.addrs).clone();
        let (view, mut node, saved) = chain(&self.reader, self.store, self.node, &addrs, true).map_err(failed)?;
        let (scale, height) = (view.scale(), view.end.height);
        *lock(&self.view) = view;
        let coins = self.spendable(1);
        // Enough in all, and too little in the coins of one transaction: a withdrawal has one ID. Their sum is asked
        // first, since putting many coins in parts is slow.
        let enough = wallet::total(&coins).is_some_and(|held| held >= amount);
        let parts = || wallet::public_parts(&coins, amount, height, scale);
        let short = || match enough.then(parts).flatten() {
            Some(_) => {
                let most = wallet::coins(wallet::at_most(&coins, 0, height, scale));
                (-4, format!("Transaction too large: too many coins, {most} NLZ at most in one now"))
            }
            None => (-6, "Insufficient funds".to_owned()),
        };
        let (spent, fee) = wallet::gather(&coins, amount, 0, height, scale).ok_or_else(short)?;
        let change = wallet::total(&spent).ok_or((-4, "not paid".into()))? - amount - fee;
        let mut outputs = vec![TOutput { value: amount, t_addr: to }];
        if change > 0 {
            let view = lock(&self.view);
            // `handed` keeps it in the store before sending: a program started again gives the next address.
            outputs.push(TOutput { value: change, t_addr: self.reader.fresh(self.seed, &view).map_err(failed)? });
        }
        let randomness = *crate::random::<32>().map_err(failed)?;
        let tx =
            wallet::pay(self.seed, &spent, outputs, None, fee, height, randomness).ok_or((-4, "not paid".into()))?;
        let id = tx.id();
        let lot = *crate::random::<32>().map_err(failed)?;
        // Listed before it is sent, as `handed` keeps it: one that may have left is never missing here.
        let coins = spent.iter().map(|coin| (coin.tx, coin.index)).collect();
        lock(&self.sent).push(Sent { tx: id, to, amount, fee, at: height, coins });
        self.written().map_err(failed)?;
        let sending = wallet::Sent::of(&tx, height);
        let watched = (saved, addrs, lock(&self.view).bond_addrs.clone());
        let nonce = crate::stamp(&tx);
        let gone = crate::handed(&self.reader, self.store, watched, (&mut node, tx, nonce, lot), height, vec![]);
        if gone.as_ref().is_err_and(|e| e.to_string().starts_with("relays:")) {
            lock(&self.sent).retain(|sent| sent.tx != id);
            self.written().map_err(failed)?;
        } else {
            lock(&self.view).sent.push(sending);
        }
        gone.map_err(failed)
    }

    /// Keeps the payments made here sealed beside the store.
    fn written(&self) -> io::Result<()> {
        let sealed = wallet::store(
            &self.reader.key,
            wallet::Kept::Withdrawals,
            &write_sent(&lock(&self.sent)),
            *crate::random::<12>()?,
        );
        crate::replaced(self.store, "withdrawals", &sealed)
    }

    /// `gettransaction`'s answer for the transaction `id`, if it paid or spent the wallet's coins.
    fn transaction(&self, id: &Digest) -> Option<String> {
        let (view, kept) = (lock(&self.view), lock(&self.sent));
        let moves: Vec<_> = view.moves.iter().filter(|m| m.tx == *id).collect();
        let ours = kept.iter().find(|sent| sent.tx == *id);
        if moves.is_empty() && ours.is_none() {
            return None;
        }
        let number = moves.first().map(|m| view.number_of(m));
        let net: i128 = moves.iter().map(|m| if m.spent { -i128::from(m.value) } else { i128::from(m.value) }).sum();
        // The view's own list: another program on the same store may have added addresses after this server's.
        let mut details: Vec<String> = (moves.iter())
            .filter(|m| !m.spent && ours.is_none())
            .filter_map(|m| {
                Some(entry("receive", view.t_addrs.get(m.address as usize)?, i128::from(m.value), Some(m.index)))
            })
            .collect();
        let (amount, fee) = match ours {
            Some(sent) => {
                details.push(entry("send", &sent.to, -i128::from(sent.amount), Some(0)));
                (-i128::from(sent.amount), format!(r#","fee":{}"#, signed(-i128::from(sent.fee))))
            }
            None => (net, String::new()),
        };
        Some(format!(
            r#"{{"txid":"{}","amount":{}{fee},"confirmations":{},{}"details":[{}]}}"#,
            rpc::hex(id),
            signed(amount),
            number.map_or(0, |at| view.depth(at)),
            number.map_or_else(String::new, |at| format!(r#""blockheight":{at},"#)),
            details.join(",")
        ))
    }

    /// Every receipt and payment as `listtransactions` lists them, oldest first, those waiting last.
    fn entries(&self) -> Vec<String> {
        let (view, kept) = (lock(&self.view), lock(&self.sent));
        let mut listed: Vec<(u64, String)> = vec![];
        // The change of a payment made here is no receipt, as Bitcoin's wallet lists none.
        let change = |tx: &Digest| kept.iter().any(|sent| sent.tx == *tx);
        for m in view.moves.iter().filter(|m| !m.spent && !change(&m.tx)) {
            let Some(at) = view.t_addrs.get(m.address as usize) else { continue };
            let text = entry("receive", at, i128::from(m.value), Some(m.index));
            let number = view.number_of(m);
            listed.push((number, mined(&text, &view, number, &m.tx)));
        }
        let unspent: Vec<(Digest, u32)> = view.public.iter().map(|coin| (coin.tx, coin.index)).collect();
        for sent in kept.iter() {
            let number = view.moves.iter().find(|m| m.spent && m.tx == sent.tx).map(|m| view.number_of(m));
            let text = entry("send", &sent.to, -i128::from(sent.amount), Some(0));
            let text = format!(r#"{},"fee":{}}}"#, &text[..text.len() - 1], signed(-i128::from(sent.fee)));
            listed.push(match number {
                Some(number) => (number, mined(&text, &view, number, &sent.tx)),
                None if sent.coins.iter().all(|coin| unspent.contains(coin)) => (u64::MAX, waiting(&text, &sent.tx)),
                None => continue,
            });
        }
        listed.sort_by_key(|(number, _)| *number);
        listed.into_iter().map(|(_, text)| text).collect()
    }
}

/// One line of `details` or `listtransactions`: what kind, the address, the amount and the output.
fn entry(category: &str, t_addr: &TAddr, amount: i128, vout: Option<u32>) -> String {
    let vout = vout.map_or_else(String::new, |vout| format!(r#","vout":{vout}"#));
    let address = quote(&tx::address::t_text(t_addr));
    format!(r#"{{"address":{address},"category":"{category}","amount":{}{vout}}}"#, signed(amount))
}

/// `text`, an entry, with its transaction in the block that is the `number`th.
fn mined(text: &str, view: &Ledger, number: u64, tx: &Digest) -> String {
    let (confirmations, id) = (view.depth(number), rpc::hex(tx));
    format!(r#"{},"confirmations":{confirmations},"blockheight":{number},"txid":"{id}"}}"#, &text[..text.len() - 1])
}

/// `text`, an entry, with its transaction waiting to be mined.
fn waiting(text: &str, tx: &Digest) -> String {
    format!(r#"{},"confirmations":0,"txid":"{}"}}"#, &text[..text.len() - 1], rpc::hex(tx))
}

/// `units`, which may be less than nothing, in NLZ.
fn signed(units: i128) -> String {
    let sign = if units < 0 { "-" } else { "" };
    format!("{sign}{}", coins(u64::try_from(units.unsigned_abs()).unwrap_or(u64::MAX)))
}

/// The file beside `store` with `.` and `what` after its name.
pub(crate) fn beside(store: &Path, what: &str) -> PathBuf {
    let mut name = store.as_os_str().to_owned();
    name.push(format!(".{what}"));
    name.into()
}

/// How to go on without the count of addresses given out.
const COUNT: &str = "write into it the number of addresses given out, or a greater one";
/// How to go on without the list of payments made.
const LIST: &str = "once every payment made is mined, or if the chain was started again, move the file away and start \
                    again: a new list is begun, and payments of the old one are shown without their fee and their \
                    change as received";

/// What `read` makes of the file beside `store` with `name` after its name, `None` if there is none: then nothing was
/// kept yet.
///
/// # Errors
/// If it is there and does not read. It holds `what`, and the wallet never goes on as if there were none: `otherwise`
/// says how to without a copy of it.
fn kept<T>(
    store: &Path,
    name: &str,
    read: impl Fn(&[u8]) -> Option<T>,
    what: &str,
    otherwise: &str,
) -> io::Result<Option<T>> {
    let file = beside(store, name);
    let failed = |why: &str| {
        let file = file.display();
        Error::other(format!("{file}, {what}, {why}. Put back a copy of it and start again. Without one: {otherwise}"))
    };
    match std::fs::read(&file) {
        Ok(bytes) => read(&bytes).map(Some).ok_or_else(|| failed("does not read as this wallet's")),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(failed(&format!("cannot be read ({e})"))),
    }
}

/// The count of addresses in the bytes of its file.
fn given(bytes: &[u8]) -> Option<usize> {
    std::str::from_utf8(bytes).ok()?.trim().parse().ok()
}

/// The payments in the bytes `write_sent` wrote, or `None` if they are not just those.
fn read_sent(mut b: &[u8]) -> Option<Vec<Sent>> {
    let mut kept = vec![];
    let number = |b: &mut &[u8]| Some(u64::from_le_bytes(*take(b)?));
    while !b.is_empty() {
        let (tx, to) = (*take(&mut b)?, *take(&mut b)?);
        let (amount, fee, at, count) = (number(&mut b)?, number(&mut b)?, number(&mut b)?, number(&mut b)?);
        let coins = (0..count).map(|_| Some((*take(&mut b)?, u32::from_le_bytes(*take(&mut b)?))));
        kept.push(Sent { tx, to, amount, fee, at, coins: coins.collect::<Option<_>>()? });
    }
    Some(kept)
}

/// The payments as bytes, for the file beside the store.
fn write_sent(kept: &[Sent]) -> Vec<u8> {
    let numbers = |sent: &Sent| [sent.amount, sent.fee, sent.at, sent.coins.len() as u64].map(u64::to_le_bytes);
    kept.iter()
        .flat_map(|sent| {
            let coins = sent.coins.iter().flat_map(|(tx, index)| [&tx[..], &index.to_le_bytes()].concat());
            [&sent.tx[..], &sent.to, numbers(sent).as_flattened(), &coins.collect::<Vec<_>>()].concat()
        })
        .collect()
}

/// The next `N` bytes of `b`.
fn take<'a, const N: usize>(b: &mut &'a [u8]) -> Option<&'a [u8; N]> {
    let (taken, rest) = b.split_first_chunk()?;
    *b = rest;
    Some(taken)
}

/// The guarded value, whether or not a thread that held it panicked.
pub(crate) fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(feature = "relay-blocks")]
    use {
        ::chain::{GENESIS_TIME, Header, TARGET},
        state::{Block, Machine, State},
        tx::Tx,
        zeroize::Zeroizing,
    };

    #[test]
    fn payments_kept_read_back_and_amounts_carry_their_sign() {
        let one = Sent { tx: [1; 64], to: [2; keys::T_ADDR], amount: 5, fee: 1, at: 9, coins: vec![([3; 64], 4)] };
        let two = Sent { tx: [5; 64], to: [6; keys::T_ADDR], amount: 7, fee: 2, at: 10, coins: vec![] };
        let bytes = write_sent(&[one, two]);
        let back = read_sent(&bytes).unwrap();
        assert_eq!(back.len(), 2);
        assert_eq!((back[0].tx, back[0].to, back[0].amount, back[0].fee, back[0].at), ([1; 64], [2; 48], 5, 1, 9));
        assert_eq!(back[0].coins, [([3; 64], 4)]);
        assert_eq!((back[1].amount, back[1].coins.len()), (7, 0));
        let whole = bytes.len() - (64 + keys::T_ADDR + 32);
        for torn in whole + 1..bytes.len() {
            assert!(read_sent(&bytes[..torn]).is_none(), "a torn last one, {torn} bytes");
        }
        assert_eq!(signed(-1_000), "-0.00001000");
        assert_eq!(signed(250 * i128::from(money::COIN)), "250.00000000");
        let line = entry("send", &[7; keys::T_ADDR], -5, Some(0));
        assert!(rpc::parse(&line).is_some() && rpc::parse(&waiting(&line, &[1; 64])).is_some());
        assert_eq!(rpc::parse(&line).unwrap().get("amount"), &Json::Number("-0.00000005".into()));
    }

    #[test]
    fn a_file_beside_the_store_that_does_not_read_is_an_error_and_none_a_first_start() {
        let dir = std::env::temp_dir().join(format!("null0z-kept-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (store, key) = (dir.join("store"), [9; 64]);
        let count = || kept(&store, "issued", given, "the count", COUNT);
        let unsealed = |sealed: &[u8]| read_sent(&wallet::stored(&key, wallet::Kept::Withdrawals, sealed)?);
        let list = || kept(&store, "withdrawals", unsealed, "the list", LIST);
        assert!(count().unwrap().is_none() && list().unwrap().is_none());

        let sent = Sent { tx: [1; 64], to: [2; keys::T_ADDR], amount: 5, fee: 1, at: 9, coins: vec![([3; 64], 4)] };
        let sealed = wallet::store(&key, wallet::Kept::Withdrawals, &write_sent(&[sent]), [4; 12]);
        crate::replaced(&store, "issued", b"12").unwrap();
        crate::replaced(&store, "withdrawals", &sealed).unwrap();
        assert_eq!((count().unwrap(), list().unwrap().map(|list| list.len())), (Some(12), Some(1)));

        for torn in [&sealed[..0], &sealed[..sealed.len() - 1]] {
            std::fs::write(beside(&store, "withdrawals"), torn).unwrap();
            assert!(list().err().unwrap().to_string().contains(LIST));
        }
        std::fs::write(beside(&store, "issued"), []).unwrap();
        assert!(count().err().unwrap().to_string().contains(COUNT));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// The block of `time` after `state` with `txs`: a mined one, whose reward is `miner`'s, or a relay's once they
    /// make them.
    #[cfg(feature = "relay-blocks")]
    fn block(state: &mut State, miner: &keys::Address, time: u64, txs: Vec<Tx>) -> Block {
        let (own, height) = (state.course().map(|course| course.mined().1), state.height());
        if own.is_none() && height == 0 {
            return state::genesis();
        }
        let fees: u64 = txs.iter().map(|tx| tx.fee).sum();
        let header = Header {
            version: state::VERSION,
            height,
            prev: state.tip(),
            time,
            difficulty: if own.is_some() { 0 } else { state.difficulty(time) },
            tree: state.tree_after(&txs).unwrap(),
            state: state.root(),
            last: own.unwrap_or([0; 64]),
            txs: [0; 64],
            nonce: 0,
        };
        let coinbase = coinbase::pay(height, &[(miner.clone(), money::reward(height) + fees)], [1; 32]);
        let (reports, wrongs, merge, results) = (vec![], vec![], vec![], vec![]);
        let mut b = Block { header, coinbase, reports, wrongs, txs, merge, results, link: None, round: 0 };
        b.header.txs = b.txs_root();
        if own.is_some() {
            state.completes(&mut b, &Machine::here()).unwrap();
        }
        b
    }

    /// Takes that block into `state` and `views`.
    #[cfg(feature = "relay-blocks")]
    fn grows(state: &mut State, views: &mut [Ledger], miner: &keys::Address, time: u64, txs: Vec<Tx>) {
        let (own, b, here) = (state.course().is_some(), block(state, miner, time, txs), Machine::here());
        let taken = if own {
            state.relayed(&b, &[], time, |_| true, &here)
        } else {
            state.apply(&b, &[0; 32], time, |_| true, &here)
        };
        assert!(taken.is_ok(), "at {time}");
        for view in views {
            let b = Block::decode(&b.encode()).unwrap();
            assert!(if own { view.runs(b, vec![]).is_some() } else { view.add(b, time, |_, _| [0; 32]) });
        }
    }

    /// A transaction that pays `coins` to `to` in the open.
    #[cfg(feature = "relay-blocks")]
    fn pays(state: &State, miner: &keys::Address, to: TAddr, coins: u8) -> Tx {
        let outputs = coinbase::pay(0, &[(miner.clone(), 1), (miner.clone(), 2)], [1; 32]).rewards;
        Tx {
            version: tx::VERSION,
            anchor: state.tree().root(),
            not_before: 0,
            reveal: [0; 32],
            pool: 0,
            moves: vec![],
            nullifiers: vec![[coins; 64], [coins + 100; 64]],
            outputs: outputs.into_iter().map(|reward| reward.output).collect(),
            t_inputs: vec![],
            t_outputs: vec![TOutput { value: u64::from(coins) * money::COIN, t_addr: to }],
            fee: tx::STEP,
            proof: vec![1],
            bond: None,
            carried: vec![],
            calls: vec![],
            full: None,
            seals: vec![],
        }
    }

    /// The wallet of `seed` as the calls see it, with no node, its chain being `view`.
    #[cfg(feature = "relay-blocks")]
    fn shows(seed: &Seed, view: Ledger) -> Wallet<'_> {
        let (key, viewer) = (Zeroizing::new([0; 64]), wallet::Viewer::new(seed, 1));
        let (change, sites) = (Mutex::new((vec![], 0)), wallet::Sites::default());
        Wallet {
            seed,
            reader: Reader { key, viewer, t_addrs: vec![], change, sites },
            store: Path::new(""),
            node: "",
            cookie: PathBuf::new(),
            addrs: Mutex::new(vec![]),
            view: Mutex::new(view),
            following: Mutex::new(()),
            sent: Mutex::new(vec![]),
        }
    }

    /// What the calls say of a payment is of its block by its number, though relays make several blocks in one step and
    /// none in another: it is one deep in the last. The numbers are no part of what every view of the chain shares.
    #[test]
    #[cfg(feature = "relay-blocks")]
    fn a_payment_in_a_relay_s_block_is_told_by_its_block_s_number_and_is_one_deep_in_the_last() {
        let (seed, miner, from) = ([6; 32], keys::address(&[9; 32], 0), money::RELAYS_FROM);
        let (to, viewer) = (keys::t_address(&keys::transparent(&seed, 0)), wallet::Viewer::new(&seed, 1));
        let mut views = [Ledger::new(viewer.clone()), Ledger::new(viewer.clone())];
        views[0].t_addrs = vec![to];
        let (mut state, at) = (State::default(), |height: u64| GENESIS_TIME + height * TARGET);
        for height in 0..from {
            let paid = (height == from - 2).then(|| pays(&state, &miner, to, 1));
            grows(&mut state, &mut views, &miner, at(height), paid.into_iter().collect());
        }
        for (coins, time) in [(2, at(from)), (3, at(from) + turns::TURN), (4, at(from + 2))] {
            let paid = pays(&state, &miner, to, coins);
            grows(&mut state, &mut views, &miner, time, vec![paid]);
        }
        let [view, stranger] = views;
        assert_eq!(view.moves.iter().map(|m| m.height).collect::<Vec<_>>(), [from - 2, from, from, from + 2]);
        assert_eq!(state.blocks(), from + 3);
        assert!(view.chained().encode() == stranger.chained().encode());

        let wallet = shows(&seed, Ledger::decode(viewer, &view.encode()).unwrap());
        let asks = |method, params: &str| wallet.called(Some(method), &rpc::parse(params).unwrap()).unwrap();
        let told = |one: &Json| ["blockheight", "confirmations"].map(|field| one.get(field).number().unwrap());
        let Json::List(listed) = rpc::parse(&asks("listtransactions", "[]")).unwrap() else { panic!("a list") };
        let blocks = [[from - 2, 5], [from, 3], [from + 1, 2], [from + 2, 1]];
        assert_eq!(listed.iter().map(told).collect::<Vec<_>>(), blocks);
        for (one, block) in listed.iter().zip(blocks) {
            let id = one.get("txid").text().unwrap();
            assert_eq!(told(&rpc::parse(&asks("gettransaction", &format!(r#"["{id}"]"#))).unwrap()), block);
        }
        // The least depth each is asked with, and what is as deep: the payment in the last block is one deep.
        let address = tx::address::t_text(&to);
        for (least, held) in [(1, 10), (2, 6), (3, 3), (4, 1)] {
            let held = coins(held * money::COIN);
            assert_eq!(asks("getbalance", &format!(r#"["*",{least}]"#)), held);
            assert_eq!(asks("getreceivedbyaddress", &format!(r#"["{address}",{least}]"#)), held);
        }
    }
}
