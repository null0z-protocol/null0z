//! The calls an exchange makes of a Bitcoin wallet, under Bitcoin's names, for the transparent pool
//! (docs/exchanges.md): `wallet rpc <store> <node> <place>`, JSON-RPC over HTTP with the
//! cookie of the `rpc` crate, written to the store's name with `.cookie` after it. The words come on standard
//! input as for every command that spends. The wallet follows the node every `EVERY`, and again before it pays.
//!
//! `getnewaddress` (the next transparent address, the wallet's from then on), `getbalance [* [minconf]]`,
//! `getreceivedbyaddress <address> [minconf]`, `sendtoaddress <address> <amount>` (transparent coins, the
//! fewest of an address it needs, to a transparent or unified address; the change to an address never used),
//! `gettransaction <txid>` and `listtransactions [* [count [skip]]]`. Amounts are in NLZ; a block's hash is the
//! node's `getblockhash` of its `blockheight`. Provisional.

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
        let given = std::fs::read_to_string(beside(store, "issued")).map_or(Ok(0), |text| text.trim().parse());
        let given: usize = given.map_err(|_| Error::other("the file of addresses given out is not a count"))?;
        for index in addrs.len()..given {
            addrs.push(keys::t_address(&keys::transparent(seed, u32::try_from(index).map_err(Error::other)?)));
        }
        let sent = std::fs::read(beside(store, "withdrawals"))
            .ok()
            .and_then(|sealed| wallet::stored(&reader.key, wallet::Kept::Withdrawals, &sealed));
        let sent = sent.map_or_else(Vec::new, |bytes| read_sent(&bytes));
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
                    .filter(|m| !m.spent && m.address as usize == index && depth(&view, m.height) >= least);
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
        std::fs::write(beside(self.store, "issued"), (index + 1).to_string())?;
        addrs.push(t_addr);
        Ok(quote(&tx::address::t_text(&t_addr)))
    }

    /// The transparent coins at least `least` blocks deep that no waiting payment spends, largest first.
    fn spendable(&self, least: u64) -> Vec<Public> {
        let (view, sent) = (lock(&self.view), lock(&self.sent));
        // A payment holds its coins until they are spent, by it or another: it can be mined for as long as that.
        let waiting: Vec<(Digest, u32)> = sent.iter().flat_map(|sent| sent.coins.clone()).collect();
        let deep: HashMap<(Digest, u32), u64> =
            view.moves.iter().filter(|m| !m.spent).map(|m| ((m.tx, m.index), m.height)).collect();
        let mut coins: Vec<Public> = (view.loose())
            .filter(|coin| !waiting.contains(&(coin.tx, coin.index)))
            .filter(|coin| deep.get(&(coin.tx, coin.index)).is_none_or(|at| depth(&view, *at) >= least))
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
        std::fs::write(beside(self.store, "withdrawals"), sealed)
    }

    /// `gettransaction`'s answer for the transaction `id`, if it paid or spent the wallet's coins.
    fn transaction(&self, id: &Digest) -> Option<String> {
        let (view, kept) = (lock(&self.view), lock(&self.sent));
        let moves: Vec<_> = view.moves.iter().filter(|m| m.tx == *id).collect();
        let ours = kept.iter().find(|sent| sent.tx == *id);
        if moves.is_empty() && ours.is_none() {
            return None;
        }
        let height = moves.first().map(|m| m.height);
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
            height.map_or(0, |at| depth(&view, at)),
            height.map_or_else(String::new, |at| format!(r#""blockheight":{at},"#)),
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
            listed.push((m.height, mined(&text, &view, m.height, &m.tx)));
        }
        let unspent: Vec<(Digest, u32)> = view.public.iter().map(|coin| (coin.tx, coin.index)).collect();
        for sent in kept.iter() {
            let height = view.moves.iter().find(|m| m.spent && m.tx == sent.tx).map(|m| m.height);
            let text = entry("send", &sent.to, -i128::from(sent.amount), Some(0));
            let text = format!(r#"{},"fee":{}}}"#, &text[..text.len() - 1], signed(-i128::from(sent.fee)));
            listed.push(match height {
                Some(height) => (height, mined(&text, &view, height, &sent.tx)),
                None if sent.coins.iter().all(|coin| unspent.contains(coin)) => (u64::MAX, waiting(&text, &sent.tx)),
                None => continue,
            });
        }
        listed.sort_by_key(|(height, _)| *height);
        listed.into_iter().map(|(_, text)| text).collect()
    }
}

/// One line of `details` or `listtransactions`: what kind, the address, the amount and the output.
fn entry(category: &str, t_addr: &TAddr, amount: i128, vout: Option<u32>) -> String {
    let vout = vout.map_or_else(String::new, |vout| format!(r#","vout":{vout}"#));
    let address = quote(&tx::address::t_text(t_addr));
    format!(r#"{{"address":{address},"category":"{category}","amount":{}{vout}}}"#, signed(amount))
}

/// `text`, an entry, with its transaction mined in the block at `height`.
fn mined(text: &str, view: &Ledger, height: u64, tx: &Digest) -> String {
    let (confirmations, id) = (depth(view, height), rpc::hex(tx));
    format!(r#"{},"confirmations":{confirmations},"blockheight":{height},"txid":"{id}"}}"#, &text[..text.len() - 1])
}

/// `text`, an entry, with its transaction waiting to be mined.
fn waiting(text: &str, tx: &Digest) -> String {
    format!(r#"{},"confirmations":0,"txid":"{}"}}"#, &text[..text.len() - 1], rpc::hex(tx))
}

/// How many blocks deep the block at `height` is: 1 for the last.
fn depth(view: &Ledger, height: u64) -> u64 {
    view.end.height.saturating_sub(height)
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

/// The payments in the bytes `write_sent` wrote; those that do not read are left out.
fn read_sent(mut b: &[u8]) -> Vec<Sent> {
    let mut kept = vec![];
    let number = |b: &mut &[u8]| Some(u64::from_le_bytes(*take(b)?));
    while let Some(sent) = (|| {
        let (tx, to) = (*take(&mut b)?, *take(&mut b)?);
        let (amount, fee, at, count) = (number(&mut b)?, number(&mut b)?, number(&mut b)?, number(&mut b)?);
        let coins = (0..count).map(|_| Some((*take(&mut b)?, u32::from_le_bytes(*take(&mut b)?))));
        Some(Sent { tx, to, amount, fee, at, coins: coins.collect::<Option<_>>()? })
    })() {
        kept.push(sent);
    }
    kept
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

    #[test]
    fn payments_kept_read_back_and_amounts_carry_their_sign() {
        let one = Sent { tx: [1; 64], to: [2; keys::T_ADDR], amount: 5, fee: 1, at: 9, coins: vec![([3; 64], 4)] };
        let two = Sent { tx: [5; 64], to: [6; keys::T_ADDR], amount: 7, fee: 2, at: 10, coins: vec![] };
        let bytes = write_sent(&[one, two]);
        let back = read_sent(&bytes);
        assert_eq!(back.len(), 2);
        assert_eq!((back[0].tx, back[0].to, back[0].amount, back[0].fee, back[0].at), ([1; 64], [2; 48], 5, 1, 9));
        assert_eq!(back[0].coins, [([3; 64], 4)]);
        assert_eq!((back[1].amount, back[1].coins.len()), (7, 0));
        assert_eq!(read_sent(&bytes[..bytes.len() - 1]).len(), 1, "a torn last one is left out");
        assert_eq!(signed(-1_000), "-0.00001000");
        assert_eq!(signed(250 * i128::from(money::COIN)), "250.00000000");
        let line = entry("send", &[7; keys::T_ADDR], -5, Some(0));
        assert!(rpc::parse(&line).is_some() && rpc::parse(&waiting(&line, &[1; 64])).is_some());
        assert_eq!(rpc::parse(&line).unwrap().get("amount"), &Json::Number("-0.00000005".into()));
    }
}
