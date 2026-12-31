//! The commands of private contracts (`wallet::ruled`): a rule shown (`rule-show`), a contract made of one (`rule-new`)
//! and handed on as text (`rule-file`), the contracts this wallet follows (`rule-join`, `rule-list`), paid into
//! (`rule-pay`) and called (`rule-call`), and what was paid in taken back once its height is there (`rule-back`).

use super::items::{held_privately, noted};
use super::multi::unplaced;
use super::release::hex;
use super::{
    Followed, Paid, Part, Reader, address, alone, handed, number, paying, proven, random, replace, say, stamp, units,
};
use hash::Digest;
use keys::Seed;
use note::{MEMO, Terms, Thing};
use rule::State;
use rule::text::Rule;
use std::cmp::Reverse;
use std::io::{self, Error, ErrorKind, Write};
use std::path::Path;
use tx::Asset;
use wallet::deed::Deed;
use wallet::ruled::{self, Calling, Contracted, Goes, call, listed, secret};
use wallet::{Coin, Kept, Ledger, Passing, Spent, coins};
use zeroize::Zeroizing;

/// The commands here that send something.
pub const COMMANDS: [&str; 3] = ["rule-pay", "rule-call", "rule-back"];

/// `rule-show <rule or contract file>` prints a rule as it is read, or a contract's.
pub fn show(file: &str) -> io::Result<()> {
    let text = Zeroizing::new(std::fs::read_to_string(file)?);
    let rule = match Contracted::parse(text.trim()) {
        Some(contracted) => contracted.rule,
        None => Rule::read(&text).map_err(Error::other)?,
    };
    println!("{}", rule.text.trim_end());
    Ok(())
}

/// The contracts kept beside `store`, with none of their notes: the store's view may have to be read again, and their
/// keys are nowhere else.
pub fn kept(key: &Digest, store: &Path) -> io::Result<Vec<Contracted>> {
    let sealed = match std::fs::read(store.with_extension("contracts")) {
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(vec![]),
        sealed => sealed?,
    };
    let known = wallet::stored(key, Kept::Contracts, &sealed).and_then(|known| ruled::decode(&known));
    known.ok_or_else(|| ErrorKind::InvalidData.into())
}

/// Keeps `new` with the contracts beside `store`, if it is not there yet.
fn keep(seed: &Seed, key: &Digest, store: &Path, new: Contracted) -> io::Result<()> {
    alone(store, || {
        let mut known = kept(key, store)?;
        if known.iter().all(|known| known.contract != new.contract) {
            known.push(new.known_to(seed));
        }
        let sealed = wallet::store(key, Kept::Contracts, &ruled::encode(&known), *random()?);
        replace(store, &store.with_extension("contracts"), &sealed)
    })
}

/// Follows the contract in `text` from now on.
pub fn join(seed: &Seed, key: &Digest, store: &Path, text: &str) -> io::Result<()> {
    let given = Contracted::parse(text.trim());
    keep(seed, key, store, given.ok_or_else(|| Error::other("no contract of this network, or not whole"))?)
}

/// A contract of the rule in `text`, with a key of its own, followed from now on: its text, for those who take part.
pub fn new(seed: &Seed, key: &Digest, store: &Path, ledger: &Ledger, text: &str) -> io::Result<Zeroizing<String>> {
    let contracted = Contracted::new(Rule::read(text).map_err(Error::other)?, *random()?, ledger.end.height);
    let text = contracted.text();
    keep(seed, key, store, contracted)?;
    Ok(text)
}

/// Runs a command here that only reads: whether `command` was one. `rule-join` and `rule-new` say what they took.
pub fn held(command: &str, rest: &[&str], ledger: &Ledger) -> io::Result<bool> {
    match (command, rest) {
        ("rule-list" | "rule-join", _) => {
            for (at, contracted) in ledger.contracts.iter().enumerate() {
                println!("Contract {}", at + 1);
                printed(ledger, contracted);
            }
            for (coin, _) in &ledger.backs {
                let (place, value) = (coin.position, coins(coin.note.value));
                println!(
                    "At place {place}: {value} NLZ{}, back to this wallet from block {}",
                    with(ledger, coin),
                    back(coin)
                );
            }
        }
        ("rule-file", [at, file]) => {
            std::fs::File::create_new(file)?.write_all(known(ledger, at)?.text().as_bytes())?;
        }
        _ => return Ok(false),
    }
    Ok(true)
}

/// Pays into a contract, calls it or takes back what was paid in: the transaction's ID.
pub fn made(
    command: &str,
    rest: &[&str],
    from: (&Seed, &Reader, &Path),
    (ledger, mut node, saved): Followed,
) -> io::Result<Digest> {
    let (seed, reader, store) = from;
    let own = keys::address(seed, 0);
    if let ("rule-back", [place]) = (command, rest) {
        let (part, passing) = taken_back(own.clone(), &ledger, number(place)?)?;
        return paying(from, (&ledger, &mut node, saved), part, (None, None, None, passing), (own.owner, [0; MEMO]));
    }
    let height = ledger.end.height;
    let (contracted, calling, needs) = asked(command, rest, Some(seed), &own.owner, &ledger)?;
    say(contracted.rule.text.trim_end());
    if let Some(goes) = &calling.next[0] {
        say(&format!("It then holds {} NLZ, with", coins(goes.value)));
        states(contracted, &goes.state);
    }
    for (condition, holds) in &needs {
        say(&format!("{}: {condition}", if *holds { "yes" } else { "no" }));
    }
    let taken = calling.taken[0].map(|(_, (coin, _))| coin);
    let pool = taken.or(calling.coins.first().map(|(coin, _)| *coin)).map_or(ledger.newest(), |coin| coin.pool);
    let made = call(seed, &calling, ledger.anchor_of(pool), height, *random()?);
    let (tx, witness) = made.ok_or_else(|| Error::other("the rule does not allow it"))?;
    let (owner, value, memo) = match (&calling.to, &calling.next[0]) {
        (Some((address, value, _, memo)), _) => (address.owner, *value, *memo),
        (None, Some(goes)) if taken.is_none() => (own.owner, goes.value, [0; MEMO]),
        _ => (own.owner, 0, [0; MEMO]),
    };
    say(&format!("paying {} and a fee of {}; proving", coins(value), coins(calling.fee)));
    let deed = Some(Deed::called(&ledger, &calling));
    let paid =
        Paid { id: Some(tx.id()), deed, ..Paid::sent(tx.nullifiers[0], owner, (value, calling.fee, height), memo) };
    let lot = random()?;
    let tx = proven(&mut node, &lot, tx, 0, &witness)?;
    let nonce = stamp(&tx);
    let watched = (saved, ledger.t_addrs.clone(), ledger.bond_addrs.clone());
    handed(reader, store, watched, (&mut node, tx, nonce, *lot), height, vec![paid])
}

/// A contract, a call of it, and each condition of its rule with whether it holds.
pub type Asking<'a> = (&'a Contracted, Calling<'a>, Vec<(&'a str, bool)>);

/// What `rule-pay` or `rule-call` with these words would do, before anything is made: the contract, the call, and each
/// condition of its rule with whether it holds, none for a payment in, which no rule is asked about. Without the `seed`
/// it cannot be made, since what it tells is not in it. `person` is whom what is paid in goes back to.
pub fn asked<'a>(
    command: &str,
    rest: &[&str],
    seed: Option<&Seed>,
    person: &Digest,
    ledger: &'a Ledger,
) -> io::Result<Asking<'a>> {
    let [at, rest @ ..] = rest else { return super::usage() };
    let contracted = known(ledger, at)?;
    let calling = Asked::read(contracted, seed, ledger, command == "rule-pay", rest)?.calling(contracted, ledger)?;
    let mut list = listed(&calling, ledger.end.height, person);
    if contracted.rule.told.is_empty() {
        list[rule::NAME].copy_from_slice(&contracted.own);
    }
    let needs = contracted.rule.asked(&list).filter(|_| calling.taken[0].is_some()).collect();
    Ok((contracted, calling, needs))
}

/// What `rule-pay` and `rule-call` are asked after the contract's number. `rule-pay <NLZ> <height>` puts coins in, which
/// come back to this wallet from that height if nothing was done with them. `rule-call` leaves the contract as it is but
/// for what is said: `stays=<NLZ>` and `amount=<amount>`, what it holds after; `ends`, that it does not go on;
/// `to=<address file>:<NLZ>` and `gives=<amount>`, what another is paid. Both take `item=<place>[:<amount>]`, a token or
/// an object of this wallet's that is brought, and `<name>=<value>` for a word of the state, or `after.<name>=<value>`
/// where one of these words is its name, `told.<name>=<value>` for one the rule is told.
struct Asked<'a> {
    taken: Option<&'a (State, Coin)>,
    next: Option<Goes>,
    until: u64,
    item: Option<Spent<'a>>,
    to: Option<(keys::Address, u64, u64, [u8; MEMO])>,
    told: Zeroizing<State>,
}

impl<'a> Asked<'a> {
    fn read(
        contracted: &'a Contracted,
        seed: Option<&Seed>,
        ledger: &'a Ledger,
        pays: bool,
        rest: &[&str],
    ) -> io::Result<Asked<'a>> {
        let rule = &contracted.rule;
        let seed = seed.filter(|_| rule.told.is_empty());
        let mut told = seed.map_or_else(Zeroizing::default, |seed| secret(seed, &contracted.contract.key));
        let taken = contracted.held.first().filter(|_| !pays);
        let (mut goes, mut until, mut words) = (Goes { state: State::default(), value: 0, amount: 0 }, 0, rest);
        match (taken, rest) {
            (Some((state, (coin, _))), _) => {
                (goes.state, goes.value, goes.amount) = (*state, coin.note.value, coin.note.thing.amount);
            }
            (None, [value, height, rest @ ..]) if pays => {
                (goes.value, until, words) = (units(value)?, number(height)?, rest);
            }
            _ if pays => return super::usage(),
            _ => return Err(Error::other("the contract holds nothing, as far as this wallet has read")),
        }
        let asset = taken.map(|(_, (coin, _))| coin.note.thing.asset);
        let much = |text| much(ledger, asset.as_ref(), text);
        let (mut item, mut to, mut gives, mut ends, mut said) = (None, None, 0, false, vec![]);
        for word in words {
            match word.split_once('=') {
                None if *word == "ends" && !pays => ends = true,
                Some(("item", text)) => {
                    let (place, amount) = text.split_once(':').map_or((text, None), |(at, much)| (at, Some(much)));
                    let asset = held_privately(ledger, place, amount)?;
                    let place: u64 = number(place)?;
                    let found = ledger.free().find(|(coin, _)| coin.position == place && coin.note.lock.is_none());
                    let (coin, path) = found.ok_or_else(|| Error::other("that note is locked"))?;
                    item = Some((coin, *path));
                    goes.amount += asset.amount();
                }
                Some(("stays", value)) if !pays => goes.value = units(value)?,
                Some(("amount", amount)) if !pays => goes.amount = much(amount)?,
                Some(("gives", amount)) if !pays => gives = much(amount)?,
                // A path may have a colon in it, an amount has none.
                Some(("to", text)) if !pays => {
                    let (file, value) = text.rsplit_once(':').ok_or(ErrorKind::InvalidInput)?;
                    to = Some((address(file)?, units(value)?));
                }
                Some((name, value)) => {
                    let (names, words, name) = match name.strip_prefix("told.") {
                        Some(name) => (&rule.told, &mut *told, name),
                        None => (&rule.state, &mut goes.state, name.strip_prefix("after.").unwrap_or(name)),
                    };
                    let range = names.iter().find(|(own, _)| own == name).map(|(_, range)| range.clone());
                    let range = range.ok_or_else(|| Error::other(format!("the rule has no word '{name}'")))?;
                    valued(&mut words[range], value, &contracted.own)?;
                    said.push(name);
                }
                None => return super::usage(),
            }
        }
        if let Some((name, _)) = rule.state.iter().find(|(name, _)| pays && !said.contains(&name.as_str())) {
            return Err(Error::other(format!("say what '{name}' is to be, as {name}=...")));
        }
        let to = to.map(|(address, value)| (address, value, gives, [0; MEMO]));
        Ok(Asked { taken, next: (!ends).then_some(goes), until, item, to, told })
    }

    /// The call, with this wallet's own coins for what the contract does not hold: two notes at most.
    fn calling(self, contracted: &'a Contracted, ledger: &'a Ledger) -> io::Result<Calling<'a>> {
        let Asked { taken, next, until, item, to, told } = self;
        if taken.is_some_and(|(_, (coin, _))| !ledger.unsent(&coin.nullifier)) {
            return Err(Error::other("a call of it is on its way"));
        }
        let shape = tx::SHAPES.iter().find(|(ins, _)| *ins == rule::SEEN).ok_or(ErrorKind::InvalidData)?;
        let fee = wallet::fee_at(shape.0, shape.1 - 1, 0, ledger.scale()).ok_or(ErrorKind::InvalidData)?;
        let wanted = [next.map(|goes| goes.value), to.as_ref().map(|(_, value, ..)| *value), Some(fee)];
        let wanted = wanted.into_iter().flatten().try_fold(0u64, u64::checked_add).ok_or(ErrorKind::InvalidInput)?;
        let brought = taken.map(|(_, (coin, _))| coin).into_iter().chain(item.iter().map(|(coin, _)| *coin));
        let pool = brought.clone().next().map(|coin| coin.pool);
        let short = wanted.saturating_sub(brought.map(|coin| coin.note.value).sum());
        let mut own: Vec<Spent<'a>> = item.into_iter().collect();
        if short > 0 {
            own.extend(plain(ledger, short, pool, rule::SEEN - rule::PLACES - own.len())?);
        }
        let pool = pool.or(own.first().map(|(coin, _)| coin.pool)).unwrap_or(ledger.newest());
        let sealed = money::OPENINGS.get(pool as usize).map_or(u64::MAX, |(_, sealed)| *sealed);
        if taken.is_none() && !(ledger.end.height + 1..sealed).contains(&until) {
            return Err(Error::other("the block it comes back from is one to come, before its pool is sealed"));
        }
        let (contract, next) = (&contracted.contract, [next, None]);
        Ok(Calling { contract, taken: [taken, None], next, until, told: *told, coins: own, to, fee })
    }
}

/// This wallet's largest notes of coins alone, of `pool` if one is named, that hold `short`: `most` at most.
fn plain(ledger: &Ledger, short: u64, pool: Option<u32>, most: usize) -> io::Result<Vec<Spent<'_>>> {
    let plain = |(coin, _): &&Coin| coin.note.lock.is_none() && coin.note.thing.amount == 0;
    let mut notes: Vec<&Coin> = ledger.free().filter(plain).collect();
    notes.sort_by_key(|(coin, _)| Reverse(coin.note.value));
    let pool = pool.or(notes.first().map(|(coin, _)| coin.pool));
    let (mut chosen, mut held) = (vec![], 0u64);
    for (coin, path) in notes.into_iter().filter(|(coin, _)| Some(coin.pool) == pool).take(most) {
        if held < short {
            held = held.saturating_add(coin.note.value);
            chosen.push((coin, *path));
        }
    }
    let enough = (held >= short).then_some(chosen);
    enough.ok_or_else(|| Error::other(format!("too little in the private balance's {most} largest notes")))
}

/// What was paid in at `place` as a payment to `own`, less the fee.
fn taken_back(own: keys::Address, ledger: &Ledger, place: u64) -> io::Result<(Part<'_>, Option<Passing>)> {
    let found = ledger.backs.iter().find(|(coin, _)| coin.position == place && ledger.unsent(&coin.nullifier));
    let (coin, path) = found.ok_or_else(|| Error::other("nothing at that place comes back: see rule-list"))?;
    if back(coin) > ledger.end.height {
        return Err(Error::other(format!("it comes back from block {}", back(coin))));
    }
    let fee = wallet::fee_at(2, 1, 0, ledger.scale()).ok_or(ErrorKind::InvalidData)?;
    let (short, mut notes) = (fee.saturating_sub(coin.note.value), vec![(coin, *path)]);
    if short > 0 {
        notes.extend(plain(ledger, short, Some(coin.pool), 1)?);
    }
    let amount = notes.iter().map(|(coin, _)| coin.note.value).sum::<u64>() - fee;
    let to = vec![(own, amount, [0; MEMO])];
    let passing = (coin.note.thing.amount > 0).then_some(Passing::Paid(coin.note.thing.amount));
    Ok((Part { coins: notes, public: vec![], to, t_to: vec![], fee, amount }, passing))
}

/// The contract numbered `at` in `rule-list`.
pub fn known<'a>(ledger: &'a Ledger, at: &str) -> io::Result<&'a Contracted> {
    let found = number::<usize>(at)?.checked_sub(1).and_then(|at| ledger.contracts.get(at));
    found.ok_or_else(|| Error::other("no contract of that number: see rule-list"))
}

/// Whether `coin`, which a contract holds, comes back to this wallet.
pub fn own(ledger: &Ledger, coin: &wallet::Owned) -> bool {
    ledger.backs.iter().any(|(own, _)| own.nullifier == coin.nullifier)
}

/// The height from which `coin`, paid into a contract, is taken back.
pub fn back(coin: &wallet::Owned) -> u64 {
    if let Some(Terms::Rule(back)) = &coin.note.lock { back.height } else { 0 }
}

/// Prints a contract: its rule, what it holds and this wallet's name in it.
fn printed(ledger: &Ledger, contracted: &Contracted) {
    println!("{}", contracted.rule.text.trim_end());
    for (state, (coin, _)) in &contracted.held {
        let paid_in = if contracted.paid_in.contains(&coin.nullifier) { ", paid in" } else { "" };
        let whose = if own(ledger, coin) { "this wallet" } else { "another" };
        let (value, height) = (coins(coin.note.value), back(coin));
        println!("It holds {value} NLZ{}{paid_in}, back to {whose} from block {height}, with", with(ledger, coin));
        states(contracted, state);
    }
    if contracted.held.is_empty() {
        println!("It holds nothing");
    }
    println!("This wallet's name in it: {}", worded(&contracted.own));
}

/// What `thing` in a note is, as much as there is of it: `None` where that is not known yet.
pub fn beside(ledger: &Ledger, thing: &Thing) -> Option<Asset> {
    let form = ledger.forms.iter().find(|form| form.id() == thing.asset)?;
    Some(if let Asset::Token(token, _) = form { Asset::Token(*token, thing.amount) } else { form.clone() })
}

/// What lies in `coin` beside its coins, if anything, as the end of a line.
fn with(ledger: &Ledger, coin: &wallet::Owned) -> String {
    let thing = &coin.note.thing;
    if thing.amount == 0 { String::new() } else { format!(" and {}", noted(thing, beside(ledger, thing))) }
}

/// Prints each word of `state` by its name.
fn states(contracted: &Contracted, state: &State) {
    for (name, value, own) in told(contracted, state) {
        say(&format!("  {name} = {value}{}", if own { " (this wallet)" } else { "" }));
    }
}

/// Each word of `state` by its name, with what it is and whether that is this wallet's name in the contract.
pub fn told<'a>(contracted: &'a Contracted, state: &'a State) -> impl Iterator<Item = (&'a str, String, bool)> {
    contracted.rule.state.iter().map(|(name, range)| {
        let words = &state[range.clone()];
        let value = if let [word] = words { word.to_string() } else { worded(words) };
        (name.as_str(), value, words.len() > 1 && contracted.own.starts_with(words))
    })
}

/// Words that are only equal or not, in hex.
pub fn worded(words: &[u64]) -> String {
    hex(&words.iter().flat_map(|word| word.to_le_bytes()).collect::<Vec<_>>())
}

/// Reads `text` into `words`: `me`, this wallet's name `own`; one word as a number, or an amount in coins that ends in
/// `NLZ`; several as [`worded`] writes them, of a name as many as there are.
fn valued(words: &mut [u64], text: &str, own: &[u64; 8]) -> io::Result<()> {
    if let ("me", Some(own)) = (text, own.get(..words.len()).filter(|own| own.len() > 1)) {
        words.copy_from_slice(own);
    } else if let [word] = words {
        *word = text.strip_suffix("NLZ").map_or_else(|| number(text), units)?;
    } else {
        let bytes = super::release::bytes(text).filter(|bytes| bytes.len() >= 8 * words.len());
        let bytes = bytes.ok_or_else(|| Error::other(format!("not a name: {text}")))?;
        for (word, bytes) in words.iter_mut().zip(bytes.as_chunks().0) {
            *word = u64::from_le_bytes(*bytes);
        }
    }
    Ok(())
}

/// The amount `text` says of the token `asset`, in its smallest units.
fn much(ledger: &Ledger, asset: Option<&Digest>, text: &str) -> io::Result<u64> {
    let form = ledger.forms.iter().find(|form| Some(&form.id()) == asset);
    let places = if let Some(Asset::Token(token, _)) = form { token.places } else { 0 };
    unplaced(text, places).ok_or_else(|| Error::other("not an amount of what the contract holds"))
}
