//! What a site asks an account to sign (`login`): to sign in, with the address a site is given and the list of the sites
//! signed in to, and to approve an action, told in the wallet's own words, with the transaction that goes with it
//! (`draft`), and to call a full contract. `wallet login`, `wallet approve`, `wallet call-pay`, and what `wallet serve`
//! answers of them. The answer is text that the person or the app sends to the site, since this program speaks to nodes
//! alone.

use crate::draft::{self, Leave, listed_tokens, tokens};
use crate::serve::{Answer, Wrong, failed, shown, wrong};
use crate::{ADDRESSES, Reader, alone, coins, random, replace, seed, watched};
use hash::{Digest, Tag, hash};
use keys::{Seed, T_ADDR, TAddr};
use login::{Action, Asks, Draft, Kind, Request, Shown, least};
use rpc::quote;
use std::io::{self, Error, ErrorKind};
use std::path::Path;
use tx::{Fallback, Tx};
use wallet::calling::Calling;
use wallet::{Kept, Ledger, SITES};
use zeroize::Zeroizing;

/// A list beside the store: what its file ends in, and what it is sealed as.
type List = (&'static str, Kept);
const LOGINS: List = ("logins", Kept::Logins);
const KINDS: List = ("kinds", Kept::Kinds);

/// The calls of `wallet serve` that are about a site.
pub const CALLS: [&str; 6] = ["login-ask", "login", "logins", "action-ask", "action", "action-send"];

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

/// A site's word for one kind of thing (`login::kind`), as the list keeps it. A number counts among the things of one
/// kind, so without this a site could say "sail 412" and draft the sale of boat 412.
struct Word {
    site: String,
    text: String,
    kind: (TAddr, u8, u8),
}

/// A sign-in made: the account, where on the web its answer goes, and the answer.
struct Signed(Account, String, String);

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
            print!("{answer}");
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
            let (request, to, does) = action(link).map_err(said)?;
            if does.transaction.is_some() {
                return Err(Error::other("this action goes with a transaction: approve it in the app"));
            }
            println!("{} asks {}:", request.site, wallet::t_text(&request.address));
            for say in says(&request.site, &does, None) {
                println!("  {say}");
            }
            println!("the answer goes to {to}, within {} s", request.expires.saturating_sub(wallet::clock()));
            println!("to approve it: wallet approve \"{link}\" {}", request.site);
        }
        [link, site] => {
            from(&action(link).map_err(said)?.0, site)?;
            let (to, answer, _) = approved(&*seed()?, link, None).map_err(said)?;
            eprintln!("signed: the answer goes to {to}");
            print!("{answer}");
        }
        _ => return crate::usage(),
    }
    Ok(())
}

/// `wallet call-pay <site> <link> <file>`, for a site that pays the fee of the call it asked for in `link`: reads in `file`
/// what the wallet sent, checks it as `login call` does, signs for the site's coin and prints the transaction in hex, which
/// the site answers after the word `taken`.
pub fn pays(rest: &[&str]) -> io::Result<()> {
    let [site, link, file] = rest else { return crate::usage() };
    let (answer, tx) =
        login::called(site, link, &std::fs::read_to_string(file)?, wallet::clock()).map_err(Error::other)?;
    println!("{}", login::hex(&signs(&*seed()?, &answer.request, tx)?.encode()));
    Ok(())
}

/// `tx`, a call in its unsigned form, signed for the site's coin that pays its fee, the account's coins left bare.
pub fn signs(seed: &Seed, request: &Request, mut tx: Tx) -> io::Result<Tx> {
    let Asks::Call(call) = &request.asks else { return Err(ErrorKind::InvalidInput.into()) };
    let payer = call.payer.ok_or_else(|| Error::other("the site does not pay for this call"))?;
    let mut own = (0..ADDRESSES).map(|index| keys::transparent(seed, index));
    let keys = own.find(|keys| keys::t_address(keys) == payer.address);
    let keys = keys.ok_or_else(|| Error::other("the coin that pays is at no address of these words"))?;
    let id = tx.id();
    for input in &mut tx.t_inputs {
        let own = input.signer() == payer.address;
        input.unsigned = None;
        if own {
            (input.key, input.other) = (keys::public(&keys).0.into(), keys::t_other(&keys));
            input.signature = keys::t_sign(&keys, &id, *random()?).into();
            input.fallback =
                if tx::both_at(tx.not_before) { Some(Fallback::sign(&keys, &id, *random()?)) } else { None };
        }
    }
    Ok(tx)
}

/// The call the site asks for in `link`, with the request and where on the web its answer goes. Only of an address the
/// wallet used at that site, as [`drafted`].
pub fn call(link: &str, ledger: &Ledger, key: &Digest, store: &Path) -> Result<(Calling, Request, String), Wrong> {
    let (request, to) = opened(link)?;
    let Asks::Call(call) = &request.asks else { return Err(wrong("link", "not a link that asks for a call")) };
    let calling = Calling::asked(call, used(&request, key, store)?.index, ledger);
    let calling = calling.ok_or_else(|| wrong("item", "the address does not hold what the call gives"))?;
    Ok((calling, request, to))
}

/// The account `request` is of, if this wallet used its address at that site.
fn used(request: &Request, key: &Digest, store: &Path) -> Result<Account, Wrong> {
    let mut used = kept(key, store).map_err(|e| failed(&e))?.into_iter();
    let account = used.find(|account| (&account.site, account.address) == (&request.site, request.address));
    account.ok_or_else(|| wrong("address", "the request is of an address this wallet has not used at the site"))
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
    let used = key.map(|key| kept(key, store)).transpose().map_err(|e| failed(&e))?.unwrap_or_default();
    let last = used.into_iter().find(|account| account.site == request.site);
    let last = last.map_or(r#""address":null,"index":null,"last":null"#.into(), |account| account.json());
    let (site, text, ends) = (quote(&request.site), quote(&text), request.expires);
    Ok(Zeroizing::new(format!(r#"{{"site":{site},"text":{text},"ends":{ends},{last}}}"#)))
}

/// What `login` answers: the sign-in made ([`signed`]).
pub fn login(seed: &Seed, store: &Path, link: &str, own: Option<u32>) -> Answer {
    let Signed(account, to, answer) = signed(seed, store, link, own)?;
    let (to, answer, account) = (quote(&to), quote(&answer), account.json());
    Ok(Zeroizing::new(format!(r#"{{"to":{to},"answer":{answer},{account}}}"#)))
}

/// The transaction of an action, as the site drafted it, and what the person is told of it.
pub type Drafted = (Draft, Shown);

/// Whether the action in `link` goes with a transaction.
pub fn goes(link: &str) -> Result<bool, Wrong> {
    Ok(action(link)?.2.transaction.is_some())
}

/// The site's `draft` of the transaction of the action in `link` compared with the chain as `ledger` has it, or `None`
/// if it is still to be fetched. Only for an address the wallet used at that site, by its list beside `store`: a site
/// that asks for another learns nothing of it, not even by a draft asked for.
pub fn drafted(
    link: &str,
    draft: Option<&str>,
    ledger: &Ledger,
    reader: &Reader,
    store: &Path,
) -> Result<Option<Drafted>, Wrong> {
    let (request, _, action) = action(link)?;
    used(&request, &reader.key, store)?;
    let Some(draft) = draft else { return Ok(None) };
    let (draft, shown) = draft::compared(&request, draft, ledger)?;
    named(&reader.key, store, &request.site, &action, &shown)?;
    Ok(Some((draft, shown)))
}

/// What `action-ask` answers: who asks, of which address, and what its signature does, a sentence each; or where to
/// fetch the transaction that goes with it, while that is not `drafted`.
pub fn action_asked(link: &str, drafted: Option<&Drafted>) -> Answer {
    let (request, to, action) = action(link)?;
    let (site, address) = (quote(&request.site), shown(&wallet::t_text(&request.address)));
    let head = format!(r#""site":{site},"ends":{},"address":{address}"#, request.expires);
    if action.transaction.is_some() && drafted.is_none() {
        let from = quote(&format!("{to}?draft={}", login::hex(&request.nonce)));
        return Ok(Zeroizing::new(format!(r#"{{{head},"draft":{from}}}"#)));
    }
    let says = says(&request.site, &action, drafted.map(|(_, shown)| shown))
        .iter()
        .map(|say| quote(say))
        .collect::<Vec<_>>()
        .join(",");
    let token = |(name, issuer, marks): (String, TAddr, &str)| {
        let (name, issuer) = (quote(&name), shown(&wallet::t_text(&issuer)));
        format!(r#"{{"name":{name},"issuer":{issuer},"marks":{}}}"#, quote(marks))
    };
    let tokens = listed_tokens(&action).map(token).collect::<Vec<_>>().join(",");
    Ok(Zeroizing::new(format!(r#"{{{head},"says":[{says}],"tokens":[{tokens}]}}"#)))
}

/// What `action` answers: the action approved ([`approved`]), and the leave for its transaction, if it goes with one.
/// The list beside `store` has the site's words in it before the answer is given.
pub fn act(
    seed: &Seed,
    link: &str,
    drafted: Option<&Drafted>,
    store: &Path,
) -> Result<(Zeroizing<String>, Option<Leave>), Wrong> {
    let (to, answer, leave) = approved(seed, link, drafted)?;
    if let Some((_, shown)) = drafted.filter(|(_, shown)| !shown.named.is_empty()) {
        let (key, (request, _, action)) = (wallet::store_key(seed), action(link)?);
        let known = || match named(&key, store, &request.site, &action, shown) {
            Ok(words) => keep(&key, store, KINDS, &words.iter().map(Word::line).collect::<String>()).map(Ok),
            Err(no) => Ok(Err(no)),
        };
        alone(store, known).map_err(|e| failed(&e))??;
    }
    Ok((Zeroizing::new(format!(r#"{{"to":{},"answer":{}}}"#, quote(&to), quote(&answer))), leave))
}

/// What `logins` answers: each address used at a site, the last used first.
pub fn listed(key: &Digest, store: &Path) -> Answer {
    let each = kept(key, store).map_err(|e| failed(&e))?.into_iter();
    let each = each.map(|account| format!(r#"{{"site":{},{}}}"#, quote(&account.site), account.json()));
    Ok(Zeroizing::new(format!(r#"{{"logins":[{}]}}"#, each.collect::<Vec<_>>().join(","))))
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

impl Word {
    fn line(&self) -> String {
        let (maker, marks, kind) = self.kind;
        format!("{} {} {marks} {kind} {}\n", self.site, wallet::t_text(&maker), self.text)
    }

    fn parse(line: &str) -> Option<Word> {
        let mut parts = line.splitn(5, ' ');
        let mut part = || parts.next();
        let (site, maker) = (part()?.into(), wallet::t_parse(part()?)?);
        let kind = (maker, part()?.parse().ok()?, part()?.parse().ok()?);
        Some(Word { site, text: part()?.into(), kind })
    }
}

impl Reader {
    /// Looks for the coins of the addresses in the list beside `store` from the next block read on, a reading under way
    /// too. Returns whether the store must be read again for one of them.
    pub fn watch(&self, store: &Path) -> io::Result<bool> {
        let kept = kept(&self.key, store)?;
        let sites = kept.iter().filter(|account| SITES.contains(&account.index));
        *crate::rpc::lock(&self.sites) = sites.map(|account| (account.index, account.address)).collect();
        Ok(kept.iter().any(|account| !account.read))
    }
}

/// Writes that the store is read, or is to be read, with every address in the list looked for.
pub fn looked(key: &Digest, store: &Path) -> io::Result<()> {
    alone(store, || {
        let mut accounts = kept(key, store)?;
        for account in &mut accounts {
            account.read = true;
        }
        keep(key, store, LOGINS, &accounts.iter().map(Account::line).collect::<String>())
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

/// [`opened`] if it is an action, with that.
fn action(link: &str) -> Result<(Request, String, Action), Wrong> {
    let (request, to) = opened(link)?;
    let Asks::Approve(action) = &request.asks else { return Err(wrong("link", "not a link to approve an action")) };
    let action = Action::clone(action);
    Ok((request, to, action))
}

/// What `action` does at `site`, a sentence each, with what the transaction that goes with it was `shown` to do.
fn says(site: &str, action: &Action, shown: Option<&Shown>) -> Vec<String> {
    let what = action.what.as_deref().unwrap_or_default();
    let thing = action.token.as_ref().map_or_else(|| format!("{what} {}", action.object), draft::name);
    let of = match &action.token {
        Some(token) => tokens(action.count, token),
        None if action.count > 1 => format!("{} of {thing}", action.count),
        None => thing.clone(),
    };
    let to = action.to.as_ref().map_or_default(wallet::t_text);
    let uses: Vec<_> = action.uses.iter().map(|(amount, word)| format!("{amount} {word}")).collect();
    let uses = format!("{}, kept by the site", uses.join(" and "));
    let site = site.strip_prefix("https://").unwrap_or(site);
    let does = match action.action {
        Kind::Use if action.ends_account() => format!("Delete your account {} at {site}.", action.object),
        Kind::Use => {
            let word = action.word.as_deref().unwrap_or_default();
            let with = if action.with > 0 { format!(" with {what} {}", action.with) } else { String::new() };
            let part = action.part.as_ref().map_or_default(|part| format!(", {part}"));
            format!("{}{}: {thing}{with}{part}.", word[..1].to_uppercase(), &word[1..])
        }
        Kind::Offer => {
            let to = if action.to.is_some() { format!("{to} alone") } else { "anyone".into() };
            format!("Offer {of} {}, to {to}.", priced(action))
        }
        Kind::Buy => format!("Buy {of} from offer {} {}, paid to {to}.", action.offer, priced(action)),
        Kind::Cancel => format!("Cancel offer {} of {thing}.", action.offer),
        Kind::Give => format!("Give {of} to {to}."),
        Kind::Claim => format!("Claim {of} for {uses}."),
        Kind::Mint => format!("Put {thing} on the chain."),
        Kind::Return => format!("Give {thing} back to the site."),
        Kind::Destroy => format!("Destroy {thing}. It is gone for good."),
    };
    let mut says = vec![does];
    // An offer to anyone is bought in parts, none of them smaller.
    let parts = action.token.filter(|_| action.action == Kind::Offer && action.to.is_none());
    let part = parts.map(|token| (token, least(action.count).get())).filter(|(_, least)| *least > 1);
    says.extend(part.map(|(token, least)| format!("It sells {} at a time or more.", tokens(least, &token))));
    let pays: Vec<_> = action.pays.iter().map(|(amount, token)| tokens(*amount, token)).collect();
    says.extend((!pays.is_empty()).then(|| format!("Costs {}.", pays.join(" and "))));
    says.extend((action.action == Kind::Use && !action.uses.is_empty()).then(|| format!("Costs {uses}.")));
    says.extend(shown.map_or_default(|shown| draft::told(action, shown)));
    says
}

/// The price of one, of a token as its places show it, and of all where that is more than one; of all alone where the
/// price of one is no amount.
fn priced(action: &Action) -> String {
    let all = coins(action.total().unwrap_or_default());
    let places = action.token.map_or(0, |token| token.places);
    match 10u64.checked_pow(places.into()).and_then(|whole| action.price.checked_mul(whole)) {
        Some(one) if action.count == 1 && places == 0 => format!("at {} NLZ", coins(one)),
        Some(one) => format!("at {} NLZ each, {all} NLZ for all", coins(one)),
        None => format!("for {all} NLZ in all"),
    }
}

/// Where on the web the answer to the action in `link` goes, and the answer, signed by the address it names: the one
/// made for the site, or one of the wallet's few. With them that address's leave for the transaction it goes with, by
/// what was `drafted`.
fn approved(seed: &Seed, link: &str, drafted: Option<&Drafted>) -> Result<(String, String, Option<Leave>), Wrong> {
    let (request, to, action) = action(link)?;
    if action.transaction.is_some() && drafted.is_none() {
        return Err(wrong("draft", "this action goes with a transaction, which the site has yet to give"));
    }
    let keys = account(seed, &request)?;
    let leave =
        |drafted: &Drafted| Leave::new(&keys, &request, &says(&request.site, &action, Some(&drafted.1)), drafted);
    let leave = drafted.map(leave).transpose().map_err(|e| failed(&e))?;
    let answer = login::Answer::sign(&keys, request, wallet::clock(), *random().map_err(|e| failed(&e))?);
    Ok((to, answer.ok_or_else(ended)?.text(), leave))
}

/// The keys of the address `request` names: the one made for the site, or one of the wallet's few.
fn account(seed: &Seed, request: &Request) -> Result<keys::Spend, Wrong> {
    let keys = [index(seed, &request.site)].into_iter().chain(0..ADDRESSES).map(|index| keys::transparent(seed, index));
    let keys = keys.into_iter().find(|keys| keys::t_address(keys) == request.address);
    keys.ok_or_else(|| wrong("address", "the request is of an address of another wallet"))
}

/// What the site that asked for a call in `request` is sent: the account's answer, and the transaction `tx` that makes the
/// call, if it does that and nothing else.
pub fn answers(seed: &Seed, request: &Request, tx: &Tx) -> Result<String, Wrong> {
    let Asks::Call(call) = &request.asks else { return Err(wrong("link", "not a link that asks for a call")) };
    call.does(&request.address, tx).map_err(|why| wrong("call", &format!("the transaction made here {why}")))?;
    let (keys, randomness) = (account(seed, request)?, *random().map_err(|e| failed(&e))?);
    let answer = login::Answer::sign(&keys, request.clone(), wallet::clock(), randomness).ok_or_else(ended)?;
    Ok(login::answered(&answer, tx))
}

/// Signs the request in `link` as address `own`, one of the wallet's few; without one as the address used at the site
/// last, or at a new site as the one made for it. The list has it before the answer is given, so its coins are looked
/// for from then on.
fn signed(seed: &Seed, store: &Path, link: &str, own: Option<u32>) -> Result<Signed, Wrong> {
    let (request, _, to) = sign_in(link)?;
    let (key, site) = (wallet::store_key(seed), request.site.clone());
    let used = kept(&key, store).map_err(|e| failed(&e))?;
    let last = || used.iter().find(|account| account.site == site).map(|account| account.index);
    let index = own.or_else(last).unwrap_or_else(|| index(seed, &site));
    let keys = keys::transparent(seed, index);
    let address = keys::t_address(&keys);
    let (request, now) = (Request { address, ..request }, wallet::clock());
    let answer = login::Answer::sign(&keys, request, now, *random().map_err(|e| failed(&e))?).ok_or_else(ended)?;
    // The same words on another device make the same address, which may have been paid before it is used here.
    let read = index < ADDRESSES;
    let mut account = Account { site, index, address, last: now, read };
    alone(store, || {
        let mut accounts = kept(&key, store)?;
        if let Some(at) = accounts.iter().position(|old| (&old.site, old.index) == (&account.site, index)) {
            account.read = accounts.remove(at).read;
        }
        accounts.insert(0, Account { site: account.site.clone(), ..account });
        keep(&key, store, LOGINS, &accounts.iter().map(Account::line).collect::<String>())
    })
    .map_err(|e| failed(&e))?;
    Ok(Signed(account, to, answer.text()))
}

/// The index of the address made for `site`: from the words and the site's name, so it is the same on every device and
/// after a restore, and no site can look for a name that shares another's address.
fn index(seed: &Seed, site: &str) -> u32 {
    let [a, b, c, d, ..] = hash(Tag::Key, &[b"site", seed, site.as_bytes()]);
    SITES.start + u32::from_le_bytes([a, b, c, d]) % (SITES.end - SITES.start)
}

/// The words beside `store`, with the word of `site` that `action` is about: for the things it stands for in the
/// transaction `shown`, which are to be of the one kind it always stood for there, and called nothing else before.
fn named(key: &Digest, store: &Path, site: &str, action: &Action, shown: &Shown) -> Result<Vec<Word>, Wrong> {
    let mut words = read(key, store, KINDS, Word::parse).map_err(|e| failed(&e))?;
    let word = action.what.as_deref().unwrap_or_default();
    for kind in shown.named.iter().filter_map(login::kind) {
        match words.iter().find(|old| old.site == site && (old.text == word || old.kind == kind)) {
            None => words.push(Word { site: site.into(), text: word.into(), kind }),
            Some(old) if old.text == word && old.kind == kind => {}
            Some(old) if old.text == word => {
                return Err(wrong("draft", &format!("the site's word {word} was for another kind of thing before")));
            }
            Some(old) => {
                return Err(wrong("draft", &format!("the site called this kind of thing {} before", old.text)));
            }
        }
    }
    Ok(words)
}

/// The sites signed in to, the last used first.
fn kept(key: &Digest, store: &Path) -> io::Result<Vec<Account>> {
    read(key, store, LOGINS, Account::parse)
}

/// What `list` beside `store` holds, a line each: nothing where there is no such file, or one this wallet cannot read.
/// One that cannot be opened now, as while another program holds it, is an error: written anew it would lose the rest.
fn read<T>(key: &Digest, store: &Path, (ends, kind): List, parse: fn(&str) -> Option<T>) -> io::Result<Vec<T>> {
    let file = store.with_extension(ends);
    let sealed = match std::fs::read(&file) {
        Err(e) if e.kind() == ErrorKind::NotFound => vec![],
        sealed => sealed.map_err(|e| io::Error::new(e.kind(), format!("{}: {e}", file.display())))?,
    };
    let kept = wallet::stored(key, kind, &sealed);
    let text = kept.as_deref().and_then(|kept| std::str::from_utf8(kept).ok()).unwrap_or_default();
    Ok(text.lines().filter_map(parse).collect())
}

/// Keeps `text` as `list` beside `store`, sealed as the store is.
fn keep(key: &Digest, store: &Path, (ends, kind): List, text: &str) -> io::Result<()> {
    replace(store, &store.with_extension(ends), &wallet::store(key, kind, text.as_bytes(), *random()?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::slice;
    use tx::Asset;

    #[test]
    fn an_account_deleted_is_said_in_the_wallets_own_sentence() {
        let says = |word: &str, what: &str| {
            let (word, what) = (Some(word.into()), Some(what.into()));
            let action =
                Action { word, what, count: 1, offer: 0, nlz: 0, fee: 0, ..draft::tests::acts(Kind::Use, [0; 64]) };
            says("https://play.example", &Action { transaction: None, ..action }, None)
        };
        assert_eq!(says("delete", "account"), ["Delete your account 412 at play.example."]);
        assert_eq!(says("delete", "card"), ["Delete: card 412."], "a word of the site's, as any other");
    }

    #[test]
    fn a_word_of_a_sites_stands_for_one_kind_of_thing_and_no_other_word_for_that() {
        let folder = crate::tests::folder("coin-site-words");
        let (key, store) = ([5; 64], folder.join("store"));
        let thing = |maker, marks, kind, number: u64| {
            let data = [&[kind][..], &number.to_le_bytes()].concat();
            Asset::Object { issuer: [maker; T_ADDR], marks, data }
        };
        let says = |site: &str, word: &str, things: &[Asset]| {
            let action = Action { what: Some(word.into()), ..draft::tests::acts(Kind::Use, [0; 64]) };
            named(&key, &store, site, &action, &Shown { named: things.to_vec(), ..Shown::default() }).map_err(|no| no.1)
        };
        let signs = |site: &str, word: &str, things: &[Asset]| {
            let text = says(site, word, things).unwrap().iter().map(Word::line).collect::<String>();
            keep(&key, &store, KINDS, &text).unwrap();
        };
        let (here, there, boat) = ("https://play.example", "https://other.example", thing(6, 0, 1, 412));
        assert!(says(here, "boat", &[boat.clone(), thing(6, 0, 2, 97)]).is_err(), "two kinds at once");
        assert_eq!(says(here, "sail", slice::from_ref(&boat)).unwrap().len(), 1);
        signs(here, "old boat", &[boat.clone(), thing(6, 0, 1, 97)]);
        signs(here, "old boat", &[thing(6, 0, 1, 5)]);
        assert_eq!(read(&key, &store, KINDS, Word::parse).unwrap().len(), 1, "once in the list");
        for other in [thing(7, 0, 1, 412), thing(6, 1, 1, 412), thing(6, 0, 2, 412)] {
            let no = says(here, "old boat", &[other]).err().expect("another kind of thing");
            assert_eq!(no, "the site's word old boat was for another kind of thing before");
        }
        let no = says(here, "sail", slice::from_ref(&boat)).err().expect("a boat under another word");
        assert_eq!(no, "the site called this kind of thing old boat before");
        signs(here, "sail", &[thing(6, 0, 2, 412)]);
        signs(there, "sail", &[boat]);
        assert_eq!(read(&key, &store, KINDS, Word::parse).unwrap().len(), 3, "each site has its own words");
        std::fs::write(store.with_extension("kinds"), "of another version").unwrap();
        assert!(read(&key, &store, KINDS, Word::parse).unwrap().is_empty());
        std::fs::remove_file(store.with_extension("kinds")).unwrap();
        std::fs::create_dir(store.with_extension("kinds")).unwrap();
        let no = read(&key, &store, KINDS, Word::parse).err().expect("one that cannot be opened is not an empty one");
        assert!(no.to_string().starts_with(&store.with_extension("kinds").display().to_string()), "{no}");
        std::fs::remove_dir_all(&folder).unwrap();
    }
}
