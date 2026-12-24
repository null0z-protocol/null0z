//! What a site asks an account to sign (`login`): to sign in, with the address a site is given and the list of the sites
//! signed in to, and to approve an action, told in the wallet's own words. `wallet login`, `wallet approve`, and what
//! `wallet serve` answers of them. The answer is text that the person or the app sends to the site, since this program
//! speaks to nodes alone.

use crate::serve::{Answer, Wrong, failed, shown, wrong};
use crate::{ADDRESSES, Reader, alone, coins, random, replace, seed, watched};
use hash::{Digest, Tag, hash};
use keys::{Seed, T_ADDR, TAddr};
use login::{Action, Asks, Kind, Request};
use rpc::quote;
use std::io::{self, Error};
use std::path::Path;
use wallet::SITES;
use zeroize::Zeroizing;

/// The calls of `wallet serve` that are about a site.
pub const CALLS: [&str; 5] = ["login-ask", "login", "logins", "action-ask", "action"];

/// An address used at a site, as the list keeps it.
struct Account {
    site: String,
    index: u32,
    address: TAddr,
    /// When it last signed in there, in seconds since 1970.
    last: u64,
    /// Whether the store's view was read with this address looked for: not so for one used here for the first time.
    read: bool,
}

/// A sign-in made: the account, where on the web its answer goes, and the answer.
struct Signed(Account, String, login::Answer);

/// `wallet login <link>` shows who asks and what; `wallet login <store> <link> <site> [address index]` signs, the site
/// written out by the person, and prints the answer.
pub fn command(rest: &[&str]) -> io::Result<()> {
    match rest {
        [link] => {
            let (request, text, to) = sign_in(link).map_err(said)?;
            println!("{} asks: {text}", request.site);
            println!("its answer goes to {to}, within {} s", request.expires.saturating_sub(wallet::clock()));
            println!("to sign in: wallet login <store> \"{link}\" {} [address index]", request.site);
        }
        [store, link, site, index @ ..] if index.len() <= 1 => {
            from(&sign_in(link).map_err(said)?.0, site)?;
            let index = index.first().map(|index| watched(index)).transpose()?;
            let Signed(account, to, answer) = signed(&*seed()?, Path::new(store), link, index).map_err(said)?;
            eprintln!("signed as {}: the answer goes to {to}", wallet::t_text(&account.address));
            print!("{}", answer.text());
        }
        _ => return crate::usage(),
    }
    Ok(())
}

/// `wallet approve <link>` shows who asks, of which address, and what; `wallet approve <link> <site>` signs, the site
/// written out by the person, and prints the answer.
pub fn approve(rest: &[&str]) -> io::Result<()> {
    match rest {
        [link] => {
            let (request, says, to) = action(link).map_err(said)?;
            println!("{} asks {}:", request.site, wallet::t_text(&request.address));
            for say in &says {
                println!("  {say}");
            }
            println!("the answer goes to {to}, within {} s", request.expires.saturating_sub(wallet::clock()));
            println!("to approve it: wallet approve \"{link}\" {}", request.site);
        }
        [link, site] => {
            from(&action(link).map_err(said)?.0, site)?;
            let (to, answer) = approved(&*seed()?, link).map_err(said)?;
            eprintln!("signed: the answer goes to {to}");
            print!("{answer}");
        }
        _ => return crate::usage(),
    }
    Ok(())
}

fn said((_, why): Wrong) -> Error {
    Error::other(why)
}

/// Whether `request` is from `site`.
fn from(request: &Request, site: &str) -> io::Result<()> {
    let other = || Error::other(format!("the link is from {}, not {site}", request.site));
    (request.site == site).then_some(()).ok_or_else(other)
}

/// What `login-ask` answers: who asks and what, and with `key`, an open wallet's, the address used there last.
pub fn asked(link: &str, key: Option<&Digest>, store: &Path) -> Answer {
    let (request, text, _) = sign_in(link)?;
    let last = key.and_then(|key| kept(key, store).into_iter().find(|account| account.site == request.site));
    let last = last.map_or(r#""address":null,"index":null,"last":null"#.into(), |account| account.json());
    let (site, text, ends) = (quote(&request.site), quote(&text), request.expires);
    Ok(Zeroizing::new(format!(r#"{{"site":{site},"text":{text},"ends":{ends},{last}}}"#)))
}

/// What `login` answers: the sign-in made ([`signed`]), with the numbers the site shows of it if it asks whether the
/// wallet is the person's.
pub fn login(seed: &Seed, store: &Path, link: &str, own: Option<u32>) -> Answer {
    let Signed(account, to, answer) = signed(seed, store, link, own)?;
    let marks = answer.request.marks();
    let (to, answer, account) = (quote(&to), quote(&answer.text()), account.json());
    Ok(Zeroizing::new(format!(r#"{{"to":{to},"answer":{answer},"marks":"{marks}",{account}}}"#)))
}

/// What `action-ask` answers: who asks, of which address, and what its signature does, a sentence each.
pub fn action_asked(link: &str) -> Answer {
    let (request, says, _) = action(link)?;
    let (site, address) = (quote(&request.site), shown(&wallet::t_text(&request.address)));
    let says = says.iter().map(|say| quote(say)).collect::<Vec<_>>().join(",");
    let ends = request.expires;
    Ok(Zeroizing::new(format!(r#"{{"site":{site},"ends":{ends},"address":{address},"says":[{says}]}}"#)))
}

/// What `action` answers: the action approved ([`approved`]).
pub fn act(seed: &Seed, link: &str) -> Answer {
    let (to, answer) = approved(seed, link)?;
    Ok(Zeroizing::new(format!(r#"{{"to":{},"answer":{}}}"#, quote(&to), quote(&answer))))
}

/// What `logins` answers: each address used at a site, the last used first.
pub fn listed(key: &Digest, store: &Path) -> Zeroizing<String> {
    let each = kept(key, store).into_iter();
    let each = each.map(|account| format!(r#"{{"site":{},{}}}"#, quote(&account.site), account.json()));
    Zeroizing::new(format!(r#"{{"logins":[{}]}}"#, each.collect::<Vec<_>>().join(",")))
}

impl Account {
    fn json(&self) -> String {
        let (address, index, last) = (shown(&wallet::t_text(&self.address)), self.index, self.last);
        format!(r#""address":{address},"index":{index},"last":{last}"#)
    }

    fn line(&self) -> String {
        let address = wallet::t_text(&self.address);
        format!("{} {} {address} {} {}\n", self.site, self.index, self.last, u8::from(self.read))
    }

    fn parse(line: &str) -> Option<Account> {
        let mut words = line.split(' ');
        let mut word = || words.next();
        let (site, index, address) = (word()?.into(), word()?.parse().ok()?, wallet::t_parse(word()?)?);
        Some(Account { site, index, address, last: word()?.parse().ok()?, read: word()? == "1" })
    }
}

impl Reader {
    /// Looks for the coins of the addresses in the list beside `store` from the next block read on, a reading under way
    /// too. Returns whether the store must be read again for one of them.
    pub fn watch(&self, store: &Path) -> bool {
        let kept = kept(&self.key, store);
        let sites = kept.iter().filter(|account| SITES.contains(&account.index));
        *crate::rpc::lock(&self.sites) = sites.map(|account| (account.index, account.address)).collect();
        kept.iter().any(|account| !account.read)
    }
}

/// Writes that the store is read, or is to be read, with every address in the list looked for.
pub fn read(key: &Digest, store: &Path) -> io::Result<()> {
    alone(store, || {
        let mut accounts = kept(key, store);
        for account in &mut accounts {
            account.read = true;
        }
        keep(key, store, &accounts)
    })
}

/// The request in `link` and where on the web its answer goes, if it may be signed now. One to sign in names no
/// address yet.
fn opened(link: &str) -> Result<(Request, String), Wrong> {
    let (request, path) = Request::asked(link.trim(), &[0; T_ADDR])
        .ok_or_else(|| wrong("link", "not a site's link, or one this wallet does not know"))?;
    if !request.signs(wallet::clock()) {
        return Err(ended());
    }
    let to = format!("{}{path}", request.site);
    Ok((request, to))
}

fn ended() -> Wrong {
    wrong("ended", "the request has ended: ask the site for a new one")
}

/// [`opened`] if it is a sign-in, with the site's line for the person.
fn sign_in(link: &str) -> Result<(Request, String, String), Wrong> {
    let (request, to) = opened(link)?;
    let Asks::SignIn(text) = &request.asks else { return Err(wrong("link", "not a link to sign in")) };
    let text = text.clone();
    Ok((request, text, to))
}

/// [`opened`] if it is an action this wallet can approve, with what it does in the wallet's words.
fn action(link: &str) -> Result<(Request, Vec<String>, String), Wrong> {
    let (request, to) = opened(link)?;
    let Asks::Approve(action) = &request.asks else { return Err(wrong("link", "not a link to approve an action")) };
    if action.moves() {
        return Err(wrong("transaction", "this action goes with a transaction, which this wallet does not make"));
    }
    let says = says(action);
    Ok((request, says, to))
}

/// What `action` does, a sentence each. One that moves coins or tokens is never told here: [`action`] refuses it.
fn says(action: &Action) -> Vec<String> {
    let what = action.what.as_deref().unwrap_or_default();
    let thing = format!("{what} {}", action.object);
    let of = if action.count > 1 { format!("{} of {thing}", action.count) } else { thing.clone() };
    let to = action.to.as_ref().map(wallet::t_text);
    let does = match action.action {
        Kind::Use => {
            let word = action.word.as_deref().unwrap_or_default();
            let with = if action.with > 0 { format!(" with {what} {}", action.with) } else { String::new() };
            let part = action.part.as_ref().map_or_default(|part| format!(", {part}"));
            format!("{}{}: {thing}{with}{part}.", word[..1].to_uppercase(), &word[1..])
        }
        Kind::Offer => {
            let all =
                action.total().filter(|_| action.count > 1).map(|all| format!(" each, {} NLZ for all", coins(all)));
            let to = to.map_or("anyone".into(), |to| format!("{to} alone"));
            format!("Offer {of} at {} NLZ{}, to {to}.", coins(action.price), all.unwrap_or_default())
        }
        Kind::Cancel => format!("Cancel offer {} of {thing}.", action.offer),
        Kind::Give => format!("Give {of} to {}.", to.unwrap_or_default()),
        Kind::Destroy => format!("Destroy {thing}. It is gone for good."),
        Kind::Buy | Kind::Claim | Kind::Mint | Kind::Return => return vec![],
    };
    let costs: Vec<_> = action.uses.iter().map(|(amount, word)| format!("{amount} {word}")).collect();
    let costs = (!costs.is_empty()).then(|| format!("Costs {}, kept by the site.", costs.join(" and ")));
    [does].into_iter().chain(costs).collect()
}

/// Where on the web the answer to the action in `link` goes, and the answer, signed by the address it names: the one
/// made for the site, or one of the wallet's few.
fn approved(seed: &Seed, link: &str) -> Result<(String, String), Wrong> {
    let (request, _, to) = action(link)?;
    let keys = [index(seed, &request.site)].into_iter().chain(0..ADDRESSES).map(|index| keys::transparent(seed, index));
    let keys = keys.into_iter().find(|keys| keys::t_address(keys) == request.address);
    let keys = keys.ok_or_else(|| wrong("address", "the request is of an address of another wallet"))?;
    let answer = login::Answer::sign(&keys, request, wallet::clock(), *random().map_err(|e| failed(&e))?);
    Ok((to, answer.ok_or_else(ended)?.text()))
}

/// Signs the request in `link` as address `own`, one of the wallet's few; without one as the address used at the site
/// last, or at a new site as the one made for it. The list has it before the answer is given, so its coins are looked
/// for from then on.
fn signed(seed: &Seed, store: &Path, link: &str, own: Option<u32>) -> Result<Signed, Wrong> {
    let (request, _, to) = sign_in(link)?;
    let (key, site) = (wallet::store_key(seed), request.site.clone());
    let last = || kept(&key, store).into_iter().find(|account| account.site == site).map(|account| account.index);
    let index = own.or_else(last).unwrap_or_else(|| index(seed, &site));
    let keys = keys::transparent(seed, index);
    let address = keys::t_address(&keys);
    let (request, now) = (Request { address, ..request }, wallet::clock());
    let answer = login::Answer::sign(&keys, request, now, *random().map_err(|e| failed(&e))?).ok_or_else(ended)?;
    // The same words on another device make the same address, which may have been paid before it is used here.
    let read = index < ADDRESSES;
    let mut account = Account { site, index, address, last: now, read };
    alone(store, || {
        let mut accounts = kept(&key, store);
        if let Some(at) = accounts.iter().position(|old| (&old.site, old.index) == (&account.site, index)) {
            account.read = accounts.remove(at).read;
        }
        accounts.insert(0, Account { site: account.site.clone(), ..account });
        keep(&key, store, &accounts)
    })
    .map_err(|e| failed(&e))?;
    Ok(Signed(account, to, answer))
}

/// The index of the address made for `site`: from the words and the site's name, so it is the same on every device and
/// after a restore, and no site can look for a name that shares another's address.
fn index(seed: &Seed, site: &str) -> u32 {
    let [a, b, c, d, ..] = hash(Tag::Key, &[b"site", seed, site.as_bytes()]);
    SITES.start + u32::from_le_bytes([a, b, c, d]) % (SITES.end - SITES.start)
}

/// The list beside `store`, the last used first.
fn kept(key: &Digest, store: &Path) -> Vec<Account> {
    let kept = std::fs::read(store.with_extension("logins")).ok().and_then(|sealed| wallet::stored(key, &sealed));
    let text = kept.as_deref().and_then(|kept| std::str::from_utf8(kept).ok()).unwrap_or_default();
    text.lines().filter_map(Account::parse).collect()
}

/// Keeps `accounts` as the list beside `store`, sealed as the store is.
fn keep(key: &Digest, store: &Path, accounts: &[Account]) -> io::Result<()> {
    let text: String = accounts.iter().map(Account::line).collect();
    replace(store, &store.with_extension("logins"), &wallet::store(key, text.as_bytes(), *random()?))
}
