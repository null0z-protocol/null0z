//! `wallet serve <store> <node>`: the wallet as a process of its own beside the desktop app, so the app holds no
//! secret. Requests come on standard input, one JSON object a line, and each is
//! answered in order on standard output, one line: `{"id":n,"call":"...",...}` gets `{"id":n,"ok":{...}}` or
//! `{"id":n,"error":{"code":"...","message":"..."}}`. A line without an `id` is an event. What the wallet says as it
//! works goes to standard error.
//!
//! Unlocked, it keeps what reading takes (the store's key, the view keys, `nk`), which shows the balance and the
//! history and cannot spend. Each payment takes the passphrase again: the spend keys are made for it and wiped
//! after. After `IDLE` with no request but reads (`balance`, `activity`, `addresses`; `touch` counts) it wipes what it keeps and
//! says `{"event":"locked"}`. The words are made or taken once, sealed under the passphrase in the file `words`
//! beside the store, and only `new` gives them out.
//!
//! - `new {"passphrase"}` → `{"words"}` and `restore {"words","passphrase"[,"birthday"]}` → `{}`, only while there
//!   is no `words` file; each leaves the wallet unlocked. A new wallet reads the chain from the release's checkpoint
//!   on; a restore from the first block, or from `birthday`, a height the person gives, which can hide coins paid
//!   before it but lose none: restoring without it shows them. Where the words are already, `restore` with this
//!   wallet's own words (they open its store) seals them under the new passphrase, for one forgotten; other words
//!   are `exists`.
//! - `use-node {"node"}` → `{}`, locked or not: the node at that IP address and port, or `<address>=<name>` for a
//!   node that must prove its name, is read from first, from the next reading on, then the nodes serve was started
//!   with; an address they pin keeps its name. Without `node`, the started list again. For this computer's node
//!   once it has caught up, and back when it stops.
//! - `words-match {"words"}` → `{"matches"}`, locked or not: whether the words open this wallet's store, the test
//!   `restore` makes where the words are already; nothing is written.
//! - `relay-state {"name"}` → `{"in_force","registered","bond","until","channels","in_channels","checks":{"passed",
//!   "judged","drawn","made","owed"},"pay_at"}`: the relay of that name (64 hex digits) as the chain read so far
//!   has it. `in_force` the period's bond; `bond` its live bonds' coins and `until` the first block their terms end
//!   at (`null` with none); `channels` how many it has open and `in_channels` their coins; `checks` its count this
//!   period: checks of it passed, reported and drawn, and reports it made and owed; `pay_at` the block the period's
//!   pay comes at.
//! - `touch` → `{}`, sent on the person's input in the app: it keeps the wallet from locking for `IDLE` and does
//!   nothing else.
//! - `calls` → `{"calls":[...]}`, every call this program answers, locked or not, and `pays_public` when `send`
//!   takes `"from":"public"`: what an app asks before it shows what needs one. A program without it answers `call`.
//! - `unlock {"passphrase"}` → `{"addresses","given"}`, `given` as `addresses` gives it; `lock` → `{}`; `change-passphrase {"passphrase","new"}` → `{}`
//!   seals the words under `new`.
//! - `new-address` → `{"index","private":{"whole","short"},"public":{...}}`: the next address not given out, 1 to 3
//!   (0 is the wallet's own), private and public of one index; `addresses` once all are.
//! - `request {"address"[,"amount"][,"memo"]}` → `{"text"}`: a payment request, `nlz:<address>?amount=<NLZ>&memo=`
//!   (the memo's bytes but letters, digits and `-._~` as `%XX`), for a QR code; `send` and `fee` take one as `to`,
//!   its amount and memo then the payment's, and one given beside it must be the same.
//! - `balance` → `{"private","ready","ready_in","public","waiting","ripens_at","moving","moves","pending_out",
//!   "height","pays_public","reading"}`: `pays_public` is always `true`, there to say `send` takes `"from":"public"`;
//!   `reading` is `true` from an unlock until the chain is first read, the answer then being the store's, as of
//!   its `height`, a little under where the wallet last read (with no store, `node` until then); `private` less what is sent and not yet mined, which is `pending_out`; `ready` the part of it a
//!   payment spends, in the two newest pools, and `ready_in` the seconds until every note of an older pool has
//!   moved and can be spent (`null` with none), if the app asks for each move as it comes due, one a block; `waiting` the mining rewards not yet spendable, the first
//!   of them from `ripens_at` (`null` with none), the `height` from which it is; `moving` the notes of a
//!   pool older than the one before, which are spent only once moved (spec: "The pool schedule"); `moves` the notes
//!   the next payment moves first, each in a transaction of its own.
//! - `activity {"from","count"}` → `{"items":[...]}`, newest first, change left out: `kind` (`received`, `sent`,
//!   `mined`, `shielded`, `unshielded`, `moved`, `sent_public` paid from the public coins in the open), `id`, `amount`, `fee`, `height` (`null` while waiting), `memo`, `state`
//!   (`waiting`, `mined`, `dropped`), `to` for what was sent, `ripens_at` for a reward not yet spendable: the
//!   `height` of `balance` from which it is.
//! - `addresses` → `{"private":[{"whole","short"}],"public":[{"whole","short"}],"given"}`: `given` the index of the
//!   last address `new-address` gave out, 0 while only the wallet's own is.
//! - `fee {"for":"send","to","amount"}` or `{"for":"move","direction","amount"}` → `{"fee"}`.
//! - `send {"passphrase","to","amount","memo"[,"direct"]}`, `to` a private, unified or public address; with
//!   `"from":"public"` the public coins pay a public `to` in the open, largest first, the change back to the
//!   largest's address (`wallet pay-public`), and `fee` takes `from` as `send` does; and
//!   `move {"passphrase","direction":"shield"|"unshield","amount"[,"direct"]}` → `{"txid"}`, each answered after
//!   `{"id":n,"event":"proving"}`. A payment spends the newest pool's notes, or else the pool before's, one pool a payment and its change
//!   kept there, and never moves a note first. `"direct":true` sends it
//!   to the node as it is when three relays cannot be drawn (audit #86); without it that is the error `relays`.
//! - `move {"passphrase","direction":"pools"[,"now":true]}` → `{}`: the mover's step, as `wallet move` takes it, the
//!   first note `moves` counts moved, or the rewards due re-noted, with none or where they press
//!   (`Ledger::pressing`), one transaction (spec: "The pool
//!   schedule"); with `now`, as `wallet move now`, every note of an older pool, which ties the moves together. The
//!   wallet keeps no spend key between requests, so the app asks for it now and then while `moves` is above 0 or
//!   rewards wait, at times of its own, never with a payment.
//! - Events: `{"event":"node","state":"catching_up"|"up_to_date"|"behind"|"unreachable","height","peers":null}`, once each
//!   time it changes (a node tells a wallet nothing of its peers), and `{"event":"locked"}`. `behind`: the node's
//!   chain ends below where this wallet last read, as a node still catching up does; the store's view is kept and
//!   the node asked again.
//!
//! Amounts are whole units, 10^-8 NLZ. Error codes: `locked`, `passphrase`, `words`, `funds`, `moving` (the two
//! newest pools hold too little until older notes move), `processor` (an arm64 processor without PMULL, the one
//! line before the program ends), `address`, `addresses`, `amount`, `memo`, `relays`, `node`, `exists`, `call`.
//! When standard input closes the process wipes what it holds and ends at once, a following under way or not.
//! Provisional.

use crate::rpc::lock as held;
use crate::{
    ADDRESSES, HALT, PAUSE, REACHED, Reader, SERVING, again, chain, kept, moved, random, send, tag, waiting, written,
};
use hash::Digest;
use keys::Seed;
use rpc::{Json, quote};
use std::fmt::Write as _;
use std::io::{self, ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};
use wallet::{Ledger, PENDING, Received};
use zeroize::{Zeroize, Zeroizing};

/// How long the wallet stays unlocked with no request.
const IDLE: Duration = Duration::from_secs(600);
/// How often it follows the node.
const EVERY: Duration = Duration::from_secs(10);
/// Every call this program answers, which `calls` lists so an app asks what it may use.
#[rustfmt::skip]
const CALLS: [&str; 19] = [
    "new", "restore", "unlock", "lock", "change-passphrase", "touch", "new-address", "request",
    "balance", "activity", "addresses", "fee", "send", "move", "calls", "use-node", "words-match", "relay-state",
    "pays_public",
];
/// The longest request, in bytes.
const LONGEST: usize = 1 << 16;

/// What an answer holds: its `ok` object, or the error's code and why.
type Answer = Result<Zeroizing<String>, Wrong>;
/// An error's code and why.
type Wrong = (&'static str, String);

/// Answers the desktop app for the wallet whose view is in `store`, following the node at `node`.
///
/// # Errors
/// When standard input cannot be read.
pub fn serve(store: &Path, node: &str) -> io::Result<()> {
    let _ = SERVING.set(());
    let service = Service {
        store,
        started: node,
        node: Mutex::new(node.to_owned()),
        words: store.with_file_name("words"),
        open: Mutex::new(None),
        following: Mutex::new(()),
        last: Mutex::new(Instant::now()),
        told: Mutex::new(String::new()),
        done: std::sync::atomic::AtomicBool::new(false),
    };
    std::thread::scope(|scope| {
        scope.spawn(|| service.watch());
        let answered = service.answer();
        service.done.store(true, Ordering::Relaxed);
        service.shut();
        // The app is gone: a following under way has 2 s to stop, then the process ends whatever it waits on, which
        // may be a node's answer for a minute. The store and the words are written as a new file renamed, so an end
        // at any point tears neither.
        let given = Instant::now();
        while service.following.try_lock().is_err() && given.elapsed() < Duration::from_secs(2) {
            std::thread::sleep(Duration::from_millis(50));
        }
        if let Err(e) = &answered {
            eprintln!("{e}");
        }
        std::process::exit(i32::from(answered.is_err()))
    })
}

/// The wallet as the calls see it.
struct Service<'a> {
    store: &'a Path,
    /// The nodes it was started with, which `use-node` with none returns to.
    started: &'a str,
    /// The nodes read from, first the one asked first; `use-node` changes it.
    node: Mutex<String>,
    /// The words sealed under the passphrase (`wallet::lock`), beside the store.
    words: PathBuf,
    /// What reading takes, and the chain as last followed: `None` while locked.
    open: Mutex<Option<Open>>,
    /// Held while the node is followed or a payment made, so the store is written by one at a time.
    following: Mutex<()>,
    /// When the last request came.
    last: Mutex<Instant>,
    /// The last `node` event, so each is told once.
    told: Mutex<String>,
    done: std::sync::atomic::AtomicBool,
}

/// The wallet unlocked.
struct Open {
    /// Shared with a following under way, which drops its copy when it ends.
    reader: Arc<Reader>,
    /// The chain as last followed, or as the store kept it until the first following this unlock ends.
    view: Option<Ledger>,
    /// Whether a following ended since the unlock: until then `view` is the store's.
    read: bool,
    /// Whether a payment was asked for since the unlock: only the first may go from the store's view.
    went: bool,
}

impl Service<'_> {
    /// Answers each request until standard input closes.
    fn answer(&self) -> io::Result<()> {
        // Read into this buffer alone, each request wiped out of it once parsed: the standard library's own
        // buffer keeps the last passphrase line and cannot be wiped.
        let mut input = own(&io::stdin())?;
        let mut read = Zeroizing::new(vec![0_u8; LONGEST]);
        let mut filled = 0;
        loop {
            let end = loop {
                if let Some(end) = read[..filled].iter().position(|byte| *byte == b'\n') {
                    break end + 1;
                }
                match input.read(&mut read[filled..]) {
                    Ok(0) if filled == 0 => return Ok(()),
                    // The input's end, or a line of `LONGEST` with no end: what is held is the request.
                    Ok(0) => break filled,
                    Ok(more) => filled += more,
                    Err(e) if e.kind() == ErrorKind::Interrupted => {}
                    Err(e) => return Err(e),
                }
            };
            let request = std::str::from_utf8(&read[..end]).map(|line| rpc::parse(line.trim()).unwrap_or(Json::Null));
            read.copy_within(end..filled, 0);
            read[filled - end..filled].zeroize();
            filled -= end;
            // A line that is not UTF-8 is a request refused, not the end of the service.
            let Ok(mut request) = request else {
                tell(r#"{"id":null,"error":{"code":"call","message":"a request is one line of UTF-8"}}"#);
                continue;
            };
            // Only what the person does keeps the wallet open: an app that reads the balance on a timer would
            // otherwise keep it open for good (audit #110).
            if !matches!(request.get("call").text(), Some("balance" | "activity" | "addresses")) {
                *held(&self.last) = Instant::now();
            }
            let id = request.get("id").number();
            let answer = match id {
                Some(id) => self.answered(id, &request),
                None => Err(wrong("call", "a request is an object with a number for its id")),
            };
            wipe(&mut request);
            let id = id.map_or("null".into(), |id| id.to_string());
            match answer {
                Ok(ok) => {
                    let mut whole = Zeroizing::new(String::with_capacity(ok.len() + 32));
                    let _ = write!(whole, r#"{{"id":{id},"ok":{}}}"#, *ok);
                    tell(&whole);
                }
                Err((code, why)) => {
                    tell(&format!(r#"{{"id":{id},"error":{{"code":"{code}","message":{}}}}}"#, quote(&why)));
                }
            }
        }
    }

    /// The answer to the request numbered `id`.
    fn answered(&self, id: u64, request: &Json) -> Answer {
        let text = |key| request.get(key).text();
        let passphrase = || {
            let given = text("passphrase").map(str::trim).filter(|passphrase| !passphrase.is_empty());
            given.ok_or_else(|| wrong("passphrase", "a passphrase is needed"))
        };
        match text("call") {
            Some("new") => self.made(None, passphrase()?, wallet::born_now()),
            Some("restore") => {
                let words = text("words").ok_or_else(|| wrong("words", "no words"))?;
                self.made(Some(words), passphrase()?, request.get("birthday").number())
            }
            Some("unlock") => {
                self.opened(&*self.seed(passphrase()?)?);
                Ok(Zeroizing::new(format!(r#"{{"addresses":{ADDRESSES},"given":{}}}"#, self.last_given())))
            }
            Some("lock") => {
                self.shut();
                Ok(Zeroizing::new("{}".into()))
            }
            Some("change-passphrase") => {
                let seed = self.seed(passphrase()?)?;
                let new = text("new").map(str::trim).filter(|new| !new.is_empty());
                self.sealed(&seed, new.ok_or_else(|| wrong("passphrase", "a new passphrase is needed"))?)?;
                Ok(Zeroizing::new("{}".into()))
            }
            Some("new-address") => self.given(),
            // The test `restore` makes where the words are already, alone: locked or not, nothing written.
            Some("words-match") => {
                let seed = wallet::seed(text("words").unwrap_or_default());
                let matches = seed.is_some_and(|seed| self.holds(&seed));
                Ok(Zeroizing::new(format!(r#"{{"matches":{matches}}}"#)))
            }
            Some("use-node") => {
                let nodes = match text("node") {
                    Some(at) => first(self.started, at).ok_or_else(|| {
                        wrong("address", "a node is an IP address and port, and may be followed by = and its name")
                    })?,
                    None => self.started.to_owned(),
                };
                *held(&self.node) = nodes;
                Ok(Zeroizing::new("{}".into()))
            }
            Some("relay-state") => {
                let name = text("name").and_then(crate::release::name);
                let name = name.ok_or_else(|| wrong("name", "a relay's name is 64 hex digits"))?;
                self.viewed(|view, _| Ok(relayed(view, &name)))
            }
            // What the person does in the app, told so the wallet stays open while they read.
            Some("touch") => Ok(Zeroizing::new("{}".into())),
            Some("request") => asked(request),
            Some("balance") => {
                let reading = held(&self.open).as_ref().is_some_and(|open| !open.read);
                self.viewed(|view, reader| Ok(balance(view, reader, reading)))
            }
            Some("activity") => {
                let (from, count) = (request.get("from").number().unwrap_or(0), request.get("count").number());
                self.viewed(|view, reader| Ok(activity(view, home(reader), from, count.unwrap_or(50))))
            }
            Some("addresses") => {
                let open = held(&self.open);
                let reader = &open.as_ref().ok_or_else(|| wrong("locked", "the wallet is locked"))?.reader;
                Ok(addresses(reader, self.last_given()))
            }
            Some("calls") => Ok(Zeroizing::new(format!(r#"{{"calls":[{}]}}"#, CALLS.map(quote).join(",")))),
            Some("fee") => {
                let opened = requested(request)?;
                self.viewed(|view, _| fee(view, opened.as_ref().unwrap_or(request)))
            }
            Some("move") if request.get("direction").text() == Some("pools") => {
                let seed = self.seed(passphrase()?)?;
                self.pools(&seed, request.get("now") == &Json::Bool(true))
            }
            Some(call @ ("send" | "move")) => {
                let seed = self.seed(passphrase()?)?;
                let opened = requested(request)?;
                let (command, rest) = self.viewed(|view, _| order(view, call, opened.as_ref().unwrap_or(request)))?;
                tell(&format!(r#"{{"id":{id},"event":"proving"}}"#));
                self.paid(&seed, command, &rest, request.get("direct") == &Json::Bool(true))
            }
            _ => Err(wrong("call", "no such call")),
        }
    }

    /// Makes the wallet, from `words` or new, seals its words under `passphrase` and unlocks it: the new words, or
    /// nothing for words given. `birthday` is kept beside the store before the words take their name, so words
    /// without it are the only torn state, and the slow, safe one.
    fn made(&self, words: Option<&str>, passphrase: &str, birthday: Option<u64>) -> Answer {
        let seed = match words {
            Some(words) => {
                wallet::seed(words).ok_or_else(|| wrong("words", "not 24 words of the list, or one wrong"))?
            }
            None => random::<32>().map_err(|e| failed(&e))?,
        };
        if std::fs::metadata(&self.words).is_ok_and(|file| file.len() > 0) {
            // A forgotten passphrase: this wallet's own words, which open its store, are sealed again under a new
            // one. Other words never take the place of these, which may be the only copy.
            if words.is_none() || !self.holds(&seed) {
                return Err(wrong("exists", "this wallet has its words already"));
            }
            self.sealed(&seed, passphrase)?;
            self.opened(&seed);
            return Ok(Zeroizing::new("{}".into()));
        }
        // Each wallet made here sets the birthday anew: one left from a wallet before, or from a `new` cut short,
        // would start this one at the checkpoint and hide what it was paid before.
        let kept = wallet::birthday_file(self.store);
        match birthday {
            Some(height) => std::fs::write(&kept, height.to_string()).map_err(|e| failed(&e))?,
            None => match std::fs::remove_file(&kept) {
                Err(e) if e.kind() != ErrorKind::NotFound => return Err(failed(&e)),
                _ => {}
            },
        }
        // The addresses given out were the wallet's before.
        let _ = std::fs::remove_file(self.store.with_extension("given"));
        self.sealed(&seed, passphrase)?;
        self.opened(&seed);
        if words.is_some() {
            return Ok(Zeroizing::new("{}".into()));
        }
        let words = wallet::words(&seed);
        let mut ok = Zeroizing::new(String::with_capacity(words.len() + 16));
        let _ = write!(ok, r#"{{"words":"{}"}}"#, *words);
        Ok(ok)
    }

    /// Seals `seed` under `passphrase` in the `words` file, synced before it takes the name, so a crash leaves the
    /// words whole or as they were.
    fn sealed(&self, seed: &Seed, passphrase: &str) -> Result<(), Wrong> {
        let sealed = wallet::lock(seed, passphrase, *random::<28>().map_err(|e| failed(&e))?);
        let new = self.words.with_extension("new");
        let mut file = std::fs::File::create(&new).map_err(|e| failed(&e))?;
        file.write_all(sealed.as_bytes()).and_then(|()| file.sync_all()).map_err(|e| failed(&e))?;
        std::fs::rename(new, &self.words).map_err(|e| failed(&e))
    }

    /// Whether the store is this seed's: it opens under the key the seed makes.
    fn holds(&self, seed: &Seed) -> bool {
        let sealed = std::fs::read(self.store).unwrap_or_default();
        wallet::stored(&wallet::store_key(seed), &sealed).is_some()
    }

    /// The next of the wallet's addresses not given out yet, private and public of one index, counted in the file
    /// `given` beside the store: address 0 is the wallet's own, and the rest go out one at a time.
    fn given(&self) -> Answer {
        let open = held(&self.open);
        let reader = &open.as_ref().ok_or_else(|| wrong("locked", "the wallet is locked"))?.reader;
        let file = self.store.with_extension("given");
        let next = self.last_given() + 1;
        let privates = reader.viewer.addresses();
        let found = (privates.get(next as usize), reader.t_addrs.get(next as usize));
        let (Some(private), Some(public)) = found else {
            return Err(wrong("addresses", &format!("all {ADDRESSES} addresses are given out")));
        };
        let (private, public) = (shown(&wallet::text(private)), shown(&wallet::t_text(public)));
        std::fs::write(&file, next.to_string()).map_err(|e| failed(&e))?;
        Ok(Zeroizing::new(format!(r#"{{"index":{next},"private":{private},"public":{public}}}"#)))
    }

    /// The index of the last address given out, 0 while only the wallet's own is.
    fn last_given(&self) -> u32 {
        let text = std::fs::read_to_string(self.store.with_extension("given")).unwrap_or_default();
        text.trim().parse().unwrap_or(0)
    }

    /// The seed sealed in the `words` file under `passphrase`.
    fn seed(&self, passphrase: &str) -> Result<Zeroizing<Seed>, Wrong> {
        let sealed =
            std::fs::read_to_string(&self.words).map_err(|_| wrong("words", "no words yet: new or restore"))?;
        wallet::unlock(sealed.trim(), passphrase).ok_or_else(|| wrong("passphrase", "not this wallet's passphrase"))
    }

    /// Keeps what reading takes for the wallet of `seed`, and the store's view, which answers until the chain is
    /// read; the chain is followed from the store at once.
    fn opened(&self, seed: &Seed) {
        let reader = Arc::new(Reader::new(seed, self.store));
        let kept = std::fs::read(self.store).ok().and_then(|sealed| wallet::stored(&reader.key, &sealed));
        let view = kept.and_then(|kept| Ledger::decode(reader.viewer.clone(), &kept));
        // A following stopped by the last lock ends at its next block: it has, once this is held, so clearing the
        // flag lets no read go on with the keys of before (audit #112).
        let _one = held(&self.following);
        HALT.store(false, Ordering::Relaxed);
        *held(&self.open) = Some(Open { reader, view, read: false, went: false });
        held(&self.told).clear();
    }

    /// Wipes what reading takes, and stops a following under way, which holds a copy of it (audit #112):
    /// whether the wallet was open.
    fn shut(&self) -> bool {
        HALT.store(true, Ordering::Relaxed);
        held(&self.open).take().is_some()
    }

    /// `then` of the chain as last followed, and of what reads it.
    fn viewed<T>(&self, then: impl FnOnce(&Ledger, &Reader) -> Result<T, Wrong>) -> Result<T, Wrong> {
        let open = held(&self.open);
        let open = open.as_ref().ok_or_else(|| wrong("locked", "the wallet is locked"))?;
        let view = open.view.as_ref().ok_or_else(|| wrong("node", "the chain is not read yet"))?;
        then(view, &open.reader)
    }

    /// Makes, proves and sends the payment `command` with `rest`, as the command of that name does: its ID.
    fn paid(&self, seed: &Seed, command: &str, rest: &[String], direct: bool) -> Answer {
        // The session's first payment asked for while the chain is still read goes from the store's view, saved at
        // a step's block, so it waits for no reading: one under way stops and starts again after it. A refusal is
        // told, never made again on another root (spec: "Wallets").
        let first =
            held(&self.open).as_mut().is_some_and(|open| !open.read && !std::mem::replace(&mut open.went, true));
        PAUSE.store(first, Ordering::Relaxed);
        let _one = held(&self.following);
        PAUSE.store(false, Ordering::Relaxed);
        let reader = held(&self.open).as_ref().map(|open| Arc::clone(&open.reader));
        let reader = reader.ok_or_else(|| wrong("locked", "the wallet is locked"))?;
        let nodes = held(&self.node).clone();
        let at = nodes.split(',').next().unwrap_or(&nodes);
        let kept = if first { kept(&reader, self.store, at).unwrap_or_else(|_| None) } else { None };
        // Each step on standard error, which the app may time: a payment's wait is measured, not guessed.
        let mut followed = if let Some(kept) = kept {
            eprintln!("paying from the store's view");
            kept
        } else {
            eprintln!("reading the chain");
            chain(&reader, self.store, &nodes, &[]).map_err(|e| wrong("node", &e.to_string()))?
        };
        followed.1.direct |= direct;
        let rest: Vec<&str> = rest.iter().map(String::as_str).collect();
        // A payment never moves a note first; what waits to move is the refusal's reason.
        let sent = send(command, &rest, seed, &reader, self.store, followed);
        // The payment shows at once, not from the next following: also one whose sending ended in an error.
        let stored = std::fs::read(self.store).ok().and_then(|sealed| wallet::stored(&reader.key, &sealed));
        let stored = stored.and_then(|saved| Ledger::decode(reader.viewer.clone(), &saved));
        let mut open = held(&self.open);
        let view = open.as_mut().filter(|open| Arc::ptr_eq(&open.reader, &reader)).and_then(|open| open.view.as_mut());
        if let (Some(view), Some(stored)) = (view, stored) {
            view.sent_since(&stored);
        }
        drop(open);
        Ok(Zeroizing::new(format!(r#"{{"txid":"{}"}}"#, rpc::hex(&sent.map_err(|e| refused(&e))?))))
    }

    /// The mover's step, as `wallet move` takes it: the first note due moved, or the rewards due re-noted
    /// (audit #162). The wallet keeps no spend key between requests, so the app asks for it.
    fn pools(&self, seed: &Seed, now: bool) -> Answer {
        let _one = held(&self.following);
        let reader = held(&self.open).as_ref().map(|open| Arc::clone(&open.reader));
        let reader = reader.ok_or_else(|| wrong("locked", "the wallet is locked"))?;
        let nodes = held(&self.node).clone();
        let followed = chain(&reader, self.store, &nodes, &[]).map_err(|e| wrong("node", &e.to_string()))?;
        let (view, ..) = moved(seed, &reader, self.store, &nodes, followed, now).map_err(|e| refused(&e))?;
        if let Some(open) = held(&self.open).as_mut().filter(|open| Arc::ptr_eq(&open.reader, &reader)) {
            (open.view, open.read) = (Some(view), true);
        }
        Ok(Zeroizing::new("{}".to_owned()))
    }

    /// Follows the node every `EVERY`, and at once after an unlock; locks after `IDLE` with no request but reads.
    fn watch(&self) {
        // What was followed last is kept as a weak pointer, and a following under way stops at its next block
        // when the wallet locks (`shut`), so a lock wipes the keys at once (audit #112).
        let (mut last, mut seen) = (None::<Instant>, Weak::<Reader>::new());
        while !self.done.load(Ordering::Relaxed) {
            std::thread::sleep(Duration::from_millis(500));
            if held(&self.last).elapsed() >= IDLE && held(&self.open).is_some() && self.shut() {
                tell(r#"{"event":"locked"}"#);
            }
            let reader = held(&self.open).as_ref().map(|open| Arc::clone(&open.reader));
            let Some(reader) = reader else { continue };
            if !Weak::ptr_eq(&seen, &Arc::downgrade(&reader)) || last.is_none_or(|at| at.elapsed() >= EVERY) {
                (last, seen) = (Some(Instant::now()), Arc::downgrade(&reader));
                drop(reader);
                self.follow();
            }
        }
    }

    /// Follows the node, sends again what is sent and not mined, and keeps the chain if the wallet is still the
    /// one unlocked.
    fn follow(&self) {
        let _one = held(&self.following);
        let open = held(&self.open).as_ref().map(|open| (Arc::clone(&open.reader), !open.read));
        let Some((reader, fresh)) = open else { return };
        if fresh {
            self.event("catching_up", None);
        }
        // A long read tells how far it has come each second, so the app shows a height while it catches up.
        let read = std::sync::atomic::AtomicBool::new(false);
        let followed = std::thread::scope(|scope| {
            scope.spawn(|| {
                while !read.load(Ordering::Relaxed) {
                    std::thread::sleep(Duration::from_secs(1));
                    let reached = REACHED.load(Ordering::Relaxed);
                    if fresh && reached > 0 && !read.load(Ordering::Relaxed) {
                        self.event("catching_up", Some(reached));
                    }
                }
            });
            let nodes = held(&self.node).clone();
            let followed = chain(&reader, self.store, &nodes, &[]);
            read.store(true, Ordering::Relaxed);
            followed
        });
        let (view, mut node, _) = match followed {
            Ok(followed) => followed,
            // Stopped by a lock: the node is as it was, and the app was told `locked`.
            Err(e) if e.kind() == ErrorKind::Interrupted => return,
            // The node is still catching up to where this wallet read: it is asked again, the store's view kept.
            Err(e) if e.kind() == ErrorKind::WouldBlock => return self.event("behind", None),
            Err(_) => return self.event("unreachable", None),
        };
        // A payment sent again goes by the relays, also after one sent directly: that choice was for the one payment,
        // and one that went by relays, handed to the node as it is, would show whose it was (audit #140). A refusal
        // here is no sign of the node.
        if let Err(e) = again(&reader.key, self.store, &view, &mut node) {
            eprintln!("{e}");
        }
        let height = view.end.height;
        if let Some(open) = held(&self.open).as_mut().filter(|open| Arc::ptr_eq(&open.reader, &reader)) {
            (open.view, open.read) = (Some(view), true);
        }
        self.event("up_to_date", Some(height));
    }

    /// Tells the node's state, if it is not what was told last.
    fn event(&self, state: &str, height: Option<u64>) {
        let height = height.map_or("null".into(), |height| height.to_string());
        let line = format!(r#"{{"event":"node","state":"{state}","height":{height},"peers":null}}"#);
        let mut told = held(&self.told);
        if *told != line {
            tell(&line);
            *told = line;
        }
    }
}

/// The balance: what is spendable less what is sent and not mined, the public coins, the rewards not yet
/// spendable with the first block one of them can be spent at (`null` with none), and what is out.
fn balance(view: &Ledger, reader: &Reader, reading: bool) -> Zeroizing<String> {
    let plain = || view.notes.iter().filter(|(coin, _)| view.own(coin) && coin.note.lock.is_none());
    let current = |coin: &wallet::Owned| coin.pool + 1 >= view.newest();
    let all: u64 = plain().filter(|(coin, _)| current(coin)).map(|(coin, _)| coin.note.value).sum();
    let moving: u64 = plain().filter(|(coin, _)| !current(coin)).map(|(coin, _)| coin.note.value).sum();
    let moves = view.due().len();
    let out = pending_out(view, reader);
    let waiting: u64 = view.ripening().iter().map(|(value, _)| value).sum();
    let ripens_at = view.ripening().iter().map(|(_, matures_at)| matures_at + 1).min();
    let ripens_at = ripens_at.map_or_else(|| "null".to_owned(), |at| at.to_string());
    let (public, height) = (wallet::total(&view.public).unwrap_or(u64::MAX), view.end.height);
    // Both pools a payment spends are ready: only a note of an older pool waits to move.
    let private = all.saturating_sub(out);
    let ready = private;
    // A note of an older pool moves at its drawn height in a block of its own, and is spendable from the block after.
    let ready_in = view.moved_by().map(|by| (by.max(height) + 2 - height) * chain::TARGET);
    let ready_in = ready_in.map_or_else(|| "null".to_owned(), |seconds| seconds.to_string());
    Zeroizing::new(format!(
        r#"{{"private":{private},"ready":{ready},"ready_in":{ready_in},"public":{public},"waiting":{waiting},"ripens_at":{ripens_at},"moving":{moving},"moves":{moves},"pending_out":{out},"height":{height},"pays_public":true,"reading":{reading}}}"#
    ))
}

/// What the wallet sent from its notes and is not yet mined, with the fees: a shielding, which pays address 0,
/// spends none of them.
fn pending_out(view: &Ledger, reader: &Reader) -> u64 {
    let (home, height) = (home(reader), view.end.height);
    let out = view.paid.iter().filter(|paid| paid.mined.is_none() && paid.at + PENDING > height);
    out.filter(|paid| Some(paid.owner) != home && !paid.open).map(|paid| paid.amount + paid.fee).sum()
}

/// The owner tag of address 0, which a shielding pays.
fn home(reader: &Reader) -> Option<Digest> {
    reader.viewer.addresses().first().map(|address| address.owner)
}

/// The wallet's history, newest first, from `from` and `count` long. A payment from the notes to `home`, address 0,
/// is a move between the wallet's own pools (or a saving): one `moved` line, the note it made left out.
fn activity(view: &Ledger, home: Option<Digest>, from: u64, count: u64) -> Zeroizing<String> {
    let height = view.end.height;
    let mut items: Vec<(u64, String)> = vec![];
    // What came to the wallet: its notes, and those it has spent since.
    let kept = view.notes.iter().filter(|(coin, _)| view.own(coin) && !view.change(coin)).map(|(coin, _)| {
        let (position, height, value, memo) = (coin.position, coin.height, coin.note.value, coin.note.memo);
        Received { position, height, value, mined: wallet::mined(coin), memo }
    });
    let moved = |paid: &&wallet::Paid| !paid.public && Some(paid.owner) == home;
    let made: Vec<_> = view.paid.iter().filter(moved).filter_map(|paid| Some((paid.mined?, paid.amount))).collect();
    for got in kept.chain(view.received.iter().copied()).filter(|got| !made.contains(&(got.height, got.value))) {
        let (kind, id) = if got.mined {
            ("mined", format!("reward-{}", got.height))
        } else {
            ("received", got.position.to_string())
        };
        let (amount, memo, at) = (got.value, quote(&written(&got.memo)), got.height);
        let item = format!(
            r#""kind":"{kind}","id":"{id}","amount":{amount},"fee":0,"height":{at},"memo":{memo},"state":"mined""#
        );
        items.push((at, item));
    }
    // A reward is in the tree once the block at `matures_at` is: from the chain's height after it.
    for (amount, matures_at) in view.ripening() {
        let (at, ripens_at) = (matures_at.saturating_sub(money::MATURITY), matures_at + 1);
        let item = format!(
            r#""kind":"mined","id":"reward-{at}","amount":{amount},"fee":0,"height":{at},"memo":"","state":"waiting","ripens_at":{ripens_at}"#
        );
        items.push((at, item));
    }
    for paid in &view.paid {
        let (state, at) = match paid.mined {
            Some(at) => ("mined", at),
            None if paid.at + PENDING > height => ("waiting", u64::MAX),
            None => ("dropped", paid.at),
        };
        let t_addr = paid.owner[keys::T_ADDR..].iter().all(|byte| *byte == 0).then(|| &paid.owner[..keys::T_ADDR]);
        let (kind, to) = match t_addr.and_then(|t_addr| t_addr.try_into().ok()) {
            _ if paid.public => ("shielded", String::new()),
            Some(t_addr) if paid.open => ("sent_public", format!(r#","to":{}"#, quote(&wallet::t_text(&t_addr)))),
            _ if moved(&paid) => ("moved", String::new()),
            Some(t_addr) => ("unshielded", format!(r#","to":{}"#, quote(&wallet::t_text(&t_addr)))),
            None => ("sent", format!(r#","to":"{}""#, tag(&paid.owner))),
        };
        let (id, amount, fee, memo) = (rpc::hex(&paid.nullifier), paid.amount, paid.fee, quote(&written(&paid.memo)));
        let mined = paid.mined.map_or("null".into(), |at| at.to_string());
        let item = format!(
            r#""kind":"{kind}","id":"{id}","amount":{amount},"fee":{fee},"height":{mined},"memo":{memo},"state":"{state}"{to}"#
        );
        items.push((at, item));
    }
    // What came to a public address, but for what the wallet's own unshielding paid it and change in the open.
    let change = |tx: &Digest| view.moves.iter().any(|coin| coin.spent && coin.tx == *tx);
    for coin in view.moves.iter().filter(|coin| !coin.spent && !change(&coin.tx)) {
        let Some(t_addr) = view.t_addrs.get(coin.address as usize) else { continue };
        let listed = crate::listed(t_addr);
        let own = view.paid.iter().any(|p| p.owner == listed && p.mined == Some(coin.height) && p.amount == coin.value);
        if !own {
            let (id, amount, at) = (format!("{}:{}", rpc::hex(&coin.tx), coin.index), coin.value, coin.height);
            items.push((
                at,
                format!(
                    r#""kind":"received","id":"{id}","amount":{amount},"fee":0,"height":{at},"memo":"","state":"mined""#
                ),
            ));
        }
    }
    items.sort_by_key(|(at, _)| std::cmp::Reverse(*at));
    let page =
        items.into_iter().skip(usize::try_from(from).unwrap_or(usize::MAX)).take(usize::try_from(count).unwrap_or(0));
    let page: Vec<String> = page.map(|(_, item)| format!("{{{item}}}")).collect();
    Zeroizing::new(format!(r#"{{"items":[{}]}}"#, page.join(",")))
}

/// The wallet's addresses, each whole and short.
fn addresses(reader: &Reader, given: u32) -> Zeroizing<String> {
    let private: Vec<String> = reader.viewer.addresses().iter().map(|address| shown(&wallet::text(address))).collect();
    let public = reader.t_addrs.iter().take(ADDRESSES as usize).map(|t_addr| shown(&wallet::t_text(t_addr)));
    let public: Vec<String> = public.collect();
    let (private, public) = (private.join(","), public.join(","));
    Zeroizing::new(format!(r#"{{"private":[{private}],"public":[{public}],"given":{given}}}"#))
}

/// The nodes `started` with `at` first, `<address>` or `<address>=<name>`, and each address once: an `at` without a
/// name keeps the name the started list pins its address to, so putting a node first never drops its check. `None`
/// if `at` is not an IP address and port, or its name not a node's.
fn first(started: &str, at: &str) -> Option<String> {
    let (address, name) = at.trim().split_once('=').map_or((at.trim(), None), |(at, name)| (at, Some(name)));
    let address = address.parse::<std::net::SocketAddr>().ok()?.to_string();
    let named = |node: &&str| node.split('=').next().is_some_and(|other| other.trim() == address);
    let pinned = started.split(',').find(named).and_then(|node| node.split_once('=')).map(|(_, name)| name.trim());
    let at = match name.or(pinned) {
        Some(name) => format!("{address}={}", crate::release::hex(&crate::release::name(name)?)),
        None => address.clone(),
    };
    let rest = started.split(',').filter(|node| !named(node)).map(str::trim);
    Some(std::iter::once(at.as_str()).chain(rest).collect::<Vec<_>>().join(","))
}

/// The relay `name` as the chain read so far has it: the period's bond, its own live bonds (their sum and the
/// first block their terms end at), its channels, its count of checks this period, and the block its pay comes at.
fn relayed(view: &Ledger, name: &[u8; 32]) -> Zeroizing<String> {
    let height = view.end.height;
    let ours = view.relays.iter().filter(|bond| bond.name == *name && bond.until > height);
    let (channels, bonds): (Vec<&wallet::Bond>, Vec<_>) = ours.partition(|bond| bond.channel);
    let bonded: u64 = bonds.iter().map(|bond| bond.value).sum();
    let until = bonds.iter().map(|bond| bond.until).min().map_or("null".into(), |until| until.to_string());
    let out: u64 = channels.iter().map(|bond| bond.value).sum();
    let registered = view.registered().any(|bond| bond.name == *name);
    let count = view.checks.tally(name);
    let paid_at = (height / money::WEEK + 1) * money::WEEK;
    Zeroizing::new(format!(
        concat!(
            r#"{{"in_force":{},"registered":{},"bond":{},"until":{},"channels":{},"in_channels":{},"#,
            r#""checks":{{"passed":{},"judged":{},"drawn":{},"made":{},"owed":{}}},"pay_at":{}}}"#
        ),
        view.bond,
        registered,
        bonded,
        until,
        channels.len(),
        out,
        count.passed,
        count.judged,
        count.drawn,
        count.made,
        count.owed,
        paid_at
    ))
}

/// An address as the app shows it: whole, and short.
fn shown(text: &str) -> String {
    let short = format!("{}…{}", text.get(..12).unwrap_or_default(), text.get(text.len() - 8..).unwrap_or_default());
    format!(r#"{{"whole":{},"short":{}}}"#, quote(text), quote(&short))
}

/// A payment request for `address`: `nlz:<address>`, then `?amount=<coins>` and `&memo=<memo>` if given, each byte
/// of the memo but letters, digits and `-._~` as `%XX`. What a QR code carries, and `send` takes as its `to`.
fn asked(request: &Json) -> Answer {
    let to = request.get("address").text().map(str::trim).ok_or_else(|| wrong("address", "no address"))?;
    let open = public(to);
    if !open && wallet::parse(to).is_none() {
        return Err(wrong("address", "not an address"));
    }
    let memo = request.get("memo").text().unwrap_or_default();
    if memo.len() > note::MEMO || open && !memo.is_empty() {
        return Err(wrong("memo", &format!("a memo is {} bytes at most, and a public address takes none", note::MEMO)));
    }
    let amount =
        request.get("amount").number().filter(|amount| *amount > 0).map(|amount| ("amount", wallet::coins(amount)));
    let memo = (!memo.is_empty()).then(|| ("memo", escaped(memo)));
    let query: Vec<String> = amount.into_iter().chain(memo).map(|(key, value)| format!("{key}={value}")).collect();
    let text = if query.is_empty() { format!("nlz:{to}") } else { format!("nlz:{to}?{}", query.join("&")) };
    Ok(Zeroizing::new(format!(r#"{{"text":{}}}"#, quote(&text))))
}

/// A `send` or `fee` request whose `to` is a payment request, opened: its address, and the amount and memo it asks
/// for, which the request's own must match where both are given. `None` for a `to` that is an address.
fn requested(request: &Json) -> Result<Option<Json>, Wrong> {
    let Some(text) = request.get("to").text().map(str::trim).filter(|to| to.starts_with("nlz:")) else {
        return Ok(None);
    };
    let (to, amount, memo) = opened(text).ok_or_else(|| wrong("address", "not a payment request"))?;
    let given = (request.get("amount").number(), request.get("memo").text().unwrap_or_default());
    if amount.is_some_and(|amount| given.0.is_some_and(|given| given != amount)) {
        return Err(wrong("amount", "the request asks for another amount"));
    }
    if !memo.is_empty() && !given.1.is_empty() && memo != given.1 {
        return Err(wrong("memo", "the request carries another memo"));
    }
    let memo = if memo.is_empty() { given.1.to_owned() } else { memo };
    let mut fields = vec![("to".to_owned(), Json::Text(to)), ("memo".to_owned(), Json::Text(memo))];
    fields.extend(amount.or(given.0).map(|amount| ("amount".to_owned(), Json::Number(amount.to_string()))));
    for key in ["for", "from", "direction"] {
        fields.extend(request.get(key).text().map(|value| (key.to_owned(), Json::Text(value.to_owned()))));
    }
    Ok(Some(Json::Object(fields)))
}

/// What the payment request `text` asks for: the address, the amount in units if it names one, and the memo. A
/// key it does not know is passed over, so a later one may be added.
fn opened(text: &str) -> Option<(String, Option<u64>, String)> {
    let rest = text.strip_prefix("nlz:")?;
    let (to, query) = rest.split_once('?').unwrap_or((rest, ""));
    let (mut amount, mut memo) = (None, String::new());
    for pair in query.split('&').filter(|pair| !pair.is_empty()) {
        match pair.split_once('=')? {
            ("amount", coins) => amount = Some(wallet::amount(coins)?),
            ("memo", text) => memo = unescaped(text)?,
            _ => {}
        }
    }
    Some((to.to_owned(), amount, memo))
}

/// `memo` with each byte but letters, digits and `-._~` as `%XX`.
fn escaped(memo: &str) -> String {
    let plain = |byte: u8| byte.is_ascii_alphanumeric() || b"-._~".contains(&byte);
    memo.bytes().map(|byte| if plain(byte) { char::from(byte).to_string() } else { format!("%{byte:02X}") }).collect()
}

/// `text` with each `%XX` its byte again: `None` if one is cut short or the bytes are not UTF-8.
fn unescaped(text: &str) -> Option<String> {
    let (mut bytes, mut out) = (text.bytes(), vec![]);
    while let Some(byte) = bytes.next() {
        out.push(if byte == b'%' {
            u8::from_str_radix(std::str::from_utf8(&[bytes.next()?, bytes.next()?]).ok()?, 16).ok()?
        } else {
            byte
        });
    }
    String::from_utf8(out).ok()
}

/// The fee a `send` or `move` would pay, its coins chosen as the payment chooses them.
fn fee(view: &Ledger, request: &Json) -> Answer {
    let amount = request.get("amount").number().ok_or_else(|| wrong("amount", "a whole number of units"))?;
    let scale = view.scale();
    // A payment spends the two newest pools' notes, so its fee is reckoned on them.
    let chosen = |pays| wallet::choose(view.free(), pays, amount, scale).map(|(_, fee)| fee);
    let fee = match (request.get("for").text(), request.get("direction").text()) {
        (Some("send"), _) if request.get("from").text() == Some("public") => wallet::fee_at(0, 0, scale),
        (Some("send"), _) => chosen(usize::from(!request.get("to").text().is_some_and(public))),
        (Some("move"), Some("unshield")) => chosen(0),
        (Some("move"), Some("shield")) => wallet::spread(0, amount, scale),
        _ => return Err(wrong("call", "for is send or move, and a move's direction shield or unshield")),
    };
    let fee = fee.ok_or_else(|| refused(&waiting(view)))?;
    Ok(Zeroizing::new(format!(r#"{{"fee":{fee}}}"#)))
}

/// The wallet command a `send` or `move` is, and what follows it as the command's own words would.
fn order(view: &Ledger, call: &str, request: &Json) -> Result<(&'static str, Vec<String>), Wrong> {
    let amount = request.get("amount").number().filter(|amount| *amount > 0);
    let coins = wallet::coins(amount.ok_or_else(|| wrong("amount", "a whole number of units above 0"))?);
    match (call, request.get("direction").text()) {
        ("send", _) => {
            let to = request.get("to").text().map(str::trim).ok_or_else(|| wrong("address", "no address"))?;
            if request.get("from").text() == Some("public") {
                let to =
                    public(to).then_some(to).ok_or_else(|| wrong("address", "public coins pay a public address"))?;
                return Ok(("pay-public", vec![to.into(), coins]));
            }
            if public(to) {
                return Ok(("unshield", vec![to.into(), coins]));
            }
            wallet::parse(to).ok_or_else(|| wrong("address", "not an address"))?;
            let memo = request.get("memo").text().unwrap_or_default();
            if memo.len() > note::MEMO {
                return Err(wrong("memo", &format!("a memo is {} bytes at most", note::MEMO)));
            }
            Ok(("pay", vec![to.into(), coins, memo.into()]))
        }
        ("move", Some("shield")) => {
            let from = view.public.first().map(|coin| coin.address);
            Ok(("shield", vec![from.ok_or_else(|| wrong("funds", "no public coins"))?.to_string(), coins]))
        }
        ("move", Some("unshield")) => {
            let home = view.t_addrs.first().ok_or_else(|| wrong("node", "the chain is not read yet"))?;
            Ok(("unshield", vec![wallet::t_text(home), coins]))
        }
        _ => Err(wrong("call", "a move's direction is shield or unshield")),
    }
}

/// Whether `to` is a public address alone: a unified one is paid at its private receiver.
fn public(to: &str) -> bool {
    wallet::t_parse(to.trim()).is_some()
}

/// The error a refused payment is.
fn refused(e: &io::Error) -> Wrong {
    let why = e.to_string();
    let code = match () {
        () if why.starts_with("too little until older notes move") => "moving",
        () if why.starts_with("too little") => "funds",
        () if why.starts_with("relays") => "relays",
        () if e.kind() == ErrorKind::InvalidInput => "address",
        () => "node",
    };
    (code, why)
}

/// An error of the operating system's, as an answer's.
fn failed(e: &io::Error) -> Wrong {
    ("node", e.to_string())
}

/// An error's code and why.
fn wrong(code: &'static str, why: &str) -> Wrong {
    (code, why.into())
}

/// Wipes every string of a request, where a passphrase or the words were.
fn wipe(json: &mut Json) {
    match json {
        Json::Number(text) | Json::Text(text) => text.zeroize(),
        Json::List(items) => items.iter_mut().for_each(wipe),
        Json::Object(fields) => fields.iter_mut().for_each(|(key, value)| {
            key.zeroize();
            wipe(value);
        }),
        Json::Null | Json::Bool(_) => {}
    }
}

/// Writes a line of the answers.
fn tell(line: &str) {
    // The whole line in one write to the stream itself: the standard library's buffer would keep a new wallet's
    // words. The lock keeps two threads' lines apart.
    let mut whole = Zeroizing::new(String::with_capacity(line.len() + 1));
    whole.push_str(line);
    whole.push('\n');
    let out = io::stdout().lock();
    let _ = own(&out).and_then(|mut out| out.write_all(whole.as_bytes()));
}

/// Standard input or output as a file of its own, read and written with no buffer.
#[cfg(unix)]
fn own(stream: &impl std::os::fd::AsFd) -> io::Result<std::fs::File> {
    Ok(stream.as_fd().try_clone_to_owned()?.into())
}

/// Standard input or output as a file of its own, read and written with no buffer.
#[cfg(windows)]
fn own(stream: &impl std::os::windows::io::AsHandle) -> io::Result<std::fs::File> {
    Ok(stream.as_handle().try_clone_to_owned()?.into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use wallet::{Paid, Viewer};

    /// A service over a store in a folder of its own, with no node.
    fn service(store: &Path) -> Service<'_> {
        Service {
            store,
            started: "127.0.0.1:1,5.180.151.214:18445=9d8623d35a3aed44bb54378f34a5e84fc16ceae79493b3d0ecbbbc8ab75769e3",
            node: Mutex::new("127.0.0.1:1".into()),
            words: store.with_file_name("words"),
            open: Mutex::new(None),
            following: Mutex::new(()),
            last: Mutex::new(Instant::now()),
            told: Mutex::new(String::new()),
            done: std::sync::atomic::AtomicBool::new(false),
        }
    }

    fn asked(service: &Service, text: &str) -> Result<String, &'static str> {
        let request = rpc::parse(text).expect("a request");
        service.answered(1, &request).map(|ok| ok.to_string()).map_err(|(code, _)| code)
    }

    #[test]
    fn the_stores_balance_answers_at_once_marked_reading() {
        let folder = std::env::temp_dir().join(format!("coin-serve-kept-{}", std::process::id()));
        std::fs::create_dir_all(&folder).unwrap();
        let store = folder.join("store");
        let seed = [4; 32];
        let mut view = Ledger::new(Viewer::new(&seed, ADDRESSES));
        view.end.height = 42;
        std::fs::write(&store, wallet::store(&Reader::new(&seed, &store).key, &view.encode(), [1; 12])).unwrap();
        let service = service(&store);
        let words = wallet::words(&seed);
        asked(&service, &format!(r#"{{"call":"restore","words":"{}","passphrase":"one"}}"#, *words)).unwrap();
        let balance = rpc::parse(&asked(&service, r#"{"call":"balance"}"#).unwrap()).unwrap();
        assert_eq!(balance.get("height").number(), Some(42));
        assert!(asked(&service, r#"{"call":"balance"}"#).unwrap().ends_with(r#""reading":true}"#));
        let relay = asked(&service, &format!(r#"{{"call":"relay-state","name":"{}"}}"#, "ab".repeat(32))).unwrap();
        let relay = rpc::parse(&relay).unwrap();
        assert_eq!((relay.get("in_force").number(), relay.get("bond").number()), (Some(money::BOND), Some(0)));
        assert_eq!(
            (relay.get("until"), relay.get("pay_at").number()),
            (&Json::Null, Some((42 / money::WEEK + 1) * money::WEEK))
        );
        // A view saved off a step's block is never paid from before the chain is read: no node is even asked.
        let reader = Reader::new(&seed, &store);
        assert!(kept(&reader, &store, "127.0.0.1:1").unwrap().is_none(), "block 41 is no step's");
        view.end.height = wallet::STEP + 1;
        std::fs::write(&store, wallet::store(&reader.key, &view.encode(), [2; 12])).unwrap();
        assert!(kept(&reader, &store, "127.0.0.1:1").is_err(), "block 60 is: the node is asked, and is not there");
        std::fs::remove_dir_all(&folder).unwrap();
    }

    #[test]
    fn the_passphrase_changes_a_forgotten_one_is_replaced_by_the_words_and_addresses_go_out_in_turn() {
        let folder = std::env::temp_dir().join(format!("coin-serve-pass-{}", std::process::id()));
        std::fs::create_dir_all(&folder).unwrap();
        let store = folder.join("store");
        let (seed, other) = ([5; 32], [6; 32]);
        let restore = |words: &str, passphrase: &str| {
            format!(r#"{{"call":"restore","words":"{words}","passphrase":"{passphrase}"}}"#)
        };
        let service = service(&store);
        asked(&service, &restore(&wallet::words(&seed), "one")).unwrap();
        assert_eq!(asked(&service, r#"{"call":"change-passphrase","passphrase":"two","new":"x"}"#), Err("passphrase"));
        asked(&service, r#"{"call":"change-passphrase","passphrase":"one","new":"two"}"#).unwrap();
        assert_eq!(asked(&service, r#"{"call":"unlock","passphrase":"one"}"#), Err("passphrase"));
        asked(&service, r#"{"call":"unlock","passphrase":"two"}"#).unwrap();
        // Forgotten: only this wallet's words, which open its store, seal again; no store, nothing to show it.
        assert_eq!(asked(&service, &restore(&wallet::words(&seed), "three")), Err("exists"), "no store yet");
        let view = Ledger::new(Viewer::new(&seed, ADDRESSES));
        std::fs::write(&store, wallet::store(&Reader::new(&seed, &store).key, &view.encode(), [1; 12])).unwrap();
        assert_eq!(asked(&service, &restore(&wallet::words(&other), "three")), Err("exists"), "another wallet's");
        let matched = |words: &str| asked(&service, &format!(r#"{{"call":"words-match","words":"{words}"}}"#));
        assert_eq!(matched(&wallet::words(&seed)).as_deref(), Ok(r#"{"matches":true}"#));
        assert_eq!(matched(&wallet::words(&other)).as_deref(), Ok(r#"{"matches":false}"#));
        assert_eq!(matched("not words").as_deref(), Ok(r#"{"matches":false}"#));
        asked(&service, &restore(&wallet::words(&seed), "three")).unwrap();
        asked(&service, r#"{"call":"unlock","passphrase":"three"}"#).unwrap();
        let given: Vec<_> = (0..4).map(|_| asked(&service, r#"{"call":"new-address"}"#)).collect();
        let index = |at: usize| rpc::parse(given[at].as_ref().unwrap()).unwrap().get("index").number();
        assert_eq!((index(0), index(1), index(2), given[3].clone()), (Some(1), Some(2), Some(3), Err("addresses")));
        let field = |call: &str, key: &str| rpc::parse(&asked(&service, call).unwrap()).unwrap().get(key).number();
        assert_eq!(field(r#"{"call":"addresses"}"#, "given"), Some(3));
        assert_eq!(field(r#"{"call":"unlock","passphrase":"three"}"#, "given"), Some(3));
        assert_eq!(asked(&service, r#"{"call":"use-node","node":"here"}"#), Err("address"));
        assert_eq!(asked(&service, r#"{"call":"use-node","node":"127.0.0.1:2=nonsense"}"#), Err("address"));
        let pinned = "5.180.151.214:18445=9d8623d35a3aed44bb54378f34a5e84fc16ceae79493b3d0ecbbbc8ab75769e3";
        asked(&service, r#"{"call":"use-node","node":"127.0.0.1:18552"}"#).unwrap();
        assert_eq!(*held(&service.node), format!("127.0.0.1:18552,127.0.0.1:1,{pinned}"));
        asked(&service, r#"{"call":"use-node","node":"5.180.151.214:18445"}"#).unwrap();
        assert_eq!(*held(&service.node), format!("{pinned},127.0.0.1:1"), "first, its name kept, each once");
        asked(&service, r#"{"call":"use-node"}"#).unwrap();
        assert_eq!(*held(&service.node), service.started, "as it was started");
        assert_eq!(asked(&service, r#"{"call":"relay-state","name":"x"}"#), Err("name"));
        let calls = asked(&service, r#"{"call":"calls"}"#).unwrap();
        assert!(["\"touch\"", "\"request\"", "\"pays_public\""].iter().all(|call| calls.contains(call)), "{calls}");
        std::fs::remove_dir_all(&folder).unwrap();
    }

    #[test]
    fn a_payment_request_carries_its_address_amount_and_memo_and_send_takes_it() {
        let to = wallet::text(&keys::address(&[5; 32], 1));
        let made = |json: &str| super::asked(&rpc::parse(json).unwrap());
        let text = made(&format!(r#"{{"address":"{to}","amount":150000000,"memo":"rent & 5%"}}"#)).unwrap();
        let text = rpc::parse(&text).unwrap().get("text").text().unwrap().to_owned();
        assert_eq!(text, format!("nlz:{to}?amount=1.5&memo=rent%20%26%205%25"));
        assert_eq!(opened(&text), Some((to.clone(), Some(150_000_000), "rent & 5%".into())));
        let send = |more: &str| requested(&rpc::parse(&format!(r#"{{"to":"{text}"{more}}}"#)).unwrap());
        let paid = send("").unwrap().unwrap();
        assert_eq!((paid.get("to").text(), paid.get("amount").number()), (Some(to.as_str()), Some(150_000_000)));
        assert_eq!(paid.get("memo").text(), Some("rent & 5%"));
        assert_eq!(send(r#","amount":150000000"#).unwrap().unwrap().get("amount").number(), Some(150_000_000));
        assert_eq!(send(r#","amount":1"#).unwrap_err().0, "amount");
        assert_eq!(send(r#","memo":"other""#).unwrap_err().0, "memo");
        let public = wallet::t_text(&keys::t_address(&keys::transparent(&[5; 32], 0)));
        assert_eq!(made(&format!(r#"{{"address":"{public}","memo":"m"}}"#)).unwrap_err().0, "memo");
        assert!(
            made(&format!(r#"{{"address":"{public}"}}"#)).is_ok_and(|text| text.contains(&format!("nlz:{public}\"")))
        );
        assert_eq!(opened("nlz:x?memo=%4"), None, "cut short");
    }

    #[test]
    fn a_restore_without_a_birthday_leaves_none_from_a_wallet_before() {
        let folder = std::env::temp_dir().join(format!("coin-serve-born-{}", std::process::id()));
        std::fs::create_dir_all(&folder).unwrap();
        let store = folder.join("store");
        std::fs::write(wallet::birthday_file(&store), "300").unwrap();
        let service = service(&store);
        let words = wallet::words(&[3; 32]);
        asked(&service, &format!(r#"{{"call":"restore","words":"{}","passphrase":"one"}}"#, *words)).unwrap();
        assert_eq!(wallet::birthday(&store), None, "a birthday from a wallet before");
        assert_eq!(Ledger::born(Viewer::new(&[3; 32], 1), wallet::birthday(&store)).end.height, 0);
        std::fs::remove_dir_all(&folder).unwrap();
    }

    #[test]
    fn the_words_are_made_once_sealed_and_the_passphrase_is_asked_again() {
        let folder = std::env::temp_dir().join(format!("coin-serve-{}", std::process::id()));
        std::fs::create_dir_all(&folder).unwrap();
        let store = folder.join("store");
        let service = service(&store);
        assert_eq!(asked(&service, r#"{"call":"unlock","passphrase":"one"}"#), Err("words"), "no words yet");
        assert_eq!(asked(&service, r#"{"call":"new","passphrase":"  "}"#), Err("passphrase"));
        let made = asked(&service, r#"{"call":"new","passphrase":"one"}"#).unwrap();
        let words = rpc::parse(&made).unwrap().get("words").text().unwrap().to_owned();
        let sealed = std::fs::read_to_string(folder.join("words")).unwrap();
        assert_eq!(
            wallet::unlock(sealed.trim(), "one").map(|seed| wallet::words(&seed).to_string()),
            Some(words.clone())
        );
        let again = format!(r#"{{"call":"restore","words":"{words}","passphrase":"two"}}"#);
        assert_eq!(asked(&service, &again), Err("exists"), "the words are given once");
        assert_eq!(asked(&service, r#"{"call":"new","passphrase":"two"}"#), Err("exists"));
        assert_eq!(asked(&service, r#"{"call":"balance"}"#), Err("node"), "unlocked, the chain not read yet");
        assert_eq!(asked(&service, r#"{"call":"lock"}"#).as_deref(), Ok("{}"));
        assert_eq!(asked(&service, r#"{"call":"balance"}"#), Err("locked"));
        assert_eq!(asked(&service, r#"{"call":"unlock","passphrase":"two"}"#), Err("passphrase"));
        assert_eq!(asked(&service, r#"{"call":"send","passphrase":"two","to":"x","amount":1}"#), Err("passphrase"));
        assert_eq!(
            asked(&service, r#"{"call":"unlock","passphrase":"one"}"#).as_deref(),
            Ok(r#"{"addresses":4,"given":0}"#)
        );
        assert_eq!(asked(&service, r#"{"call":"pay"}"#), Err("call"));
        let shown = rpc::parse(&asked(&service, r#"{"call":"addresses"}"#).unwrap()).unwrap();
        let address = shown.get("private").param(0).get("whole").text().and_then(wallet::parse);
        let seed = wallet::seed(&words).unwrap();
        assert_eq!(address.map(|address| address.owner), Some(keys::address(&seed, 0).owner), "before any chain");
        assert_eq!(
            shown.get("public").param(3).get("whole").text(),
            Some(wallet::t_text(&keys::t_address(&keys::transparent(&seed, 3))).as_str())
        );
        std::fs::remove_dir_all(&folder).unwrap();
        let mut request = rpc::parse(r#"{"passphrase":"one","list":["two"]}"#).unwrap();
        wipe(&mut request);
        let (none, empty) = (String::new, || Json::Text(String::new()));
        assert_eq!(
            request,
            Json::Object(vec![(none(), empty()), (none(), Json::List(vec![empty()]))]),
            "wiped, keys too"
        );
    }

    #[test]
    fn the_balance_and_the_history_as_the_app_shows_them() {
        let seed = [5; 32];
        let missing = std::env::temp_dir().join(format!("coin-serve-none-{}", std::process::id()));
        let reader = Reader::new(&seed, &missing);
        let mut view = Ledger::new(Viewer::new(&seed, ADDRESSES));
        view.t_addrs = reader.t_addrs[..ADDRESSES as usize].to_vec();
        view.end.height = 100;
        let own = keys::address(&seed, 0).owner;
        let paid = |owner, amount, at, mined| Paid {
            nullifier: [u8::try_from(at).unwrap(); 64],
            owner,
            amount,
            fee: 7,
            at,
            mined,
            memo: [0; note::MEMO],
            public: owner == own,
            open: false,
        };
        let elsewhere = crate::listed(&[9; keys::T_ADDR]);
        view.paid = vec![
            paid([3; 64], 1_000, 10, None),
            paid(elsewhere, 2_000, 40, Some(50)),
            paid(own, 3_000, 98, None),
            paid([4; 64], 4_000, 99, None),
            // To the wallet's own address 0 from its notes: a move, not a shielding.
            Paid { public: false, ..paid(own, 500, 25, Some(30)) },
        ];
        let got =
            |position, height, value| wallet::Received { position, height, value, mined: false, memo: [0; note::MEMO] };
        // A note received and spent since, and the note the move made, which its line stands for.
        view.received = vec![got(7, 20, 600), got(8, 30, 500)];
        let raw = balance(&view, &reader, false);
        assert!(raw.contains(r#""waiting":0,"ripens_at":null"#), "no reward ripens: {}", raw.as_str());
        assert!(raw.contains(r#""ready_in":null"#), "nothing moves: {}", raw.as_str());
        let balance = rpc::parse(&raw).unwrap();
        assert_eq!(balance.get("pending_out").number(), Some(4_007), "what is out, the shielding and the dropped not");
        assert_eq!((balance.get("private").number(), balance.get("height").number()), (Some(0), Some(100)));
        assert_eq!((balance.get("moving").number(), balance.get("moves").number()), (Some(0), Some(0)));
        let listed = rpc::parse(&activity(&view, Some(own), 0, 10)).unwrap();
        let items = |key: &str| {
            (0..6)
                .map(|at| listed.get("items").param(at).get(key).text().unwrap_or_default().to_owned())
                .collect::<Vec<_>>()
        };
        let kinds = items("kind");
        let newest = ["shielded", "sent", "unshielded", "moved", "received", "sent"];
        assert_eq!(kinds, newest, "the waiting first, then the newest");
        assert!(listed.get("items").param(6).get("kind").text().is_none(), "the moved note is not received");
        let states = items("state");
        assert_eq!(states, ["waiting", "waiting", "mined", "mined", "mined", "dropped"]);
        assert_eq!(listed.get("items").param(2).get("to").text(), Some(wallet::t_text(&[9; keys::T_ADDR]).as_str()));
        let page = rpc::parse(&activity(&view, Some(own), 5, 10)).unwrap();
        assert_eq!(page.get("items").param(0).get("amount").number(), Some(1_000));
        let fee =
            |text: &str| fee(&view, &rpc::parse(text).unwrap()).map(|ok| ok.to_string()).map_err(|(code, _)| code);
        assert_eq!(fee(r#"{"for":"send","to":"x","amount":5}"#), Err("funds"), "no notes");
        assert!(
            fee(r#"{"for":"move","direction":"shield","amount":500000}"#).is_ok_and(|ok| ok.starts_with(r#"{"fee":"#))
        );
        assert_eq!(fee(r#"{"for":"move","direction":"up","amount":5}"#), Err("call"));
        let order = |text: &str| order(&view, "move", &rpc::parse(text).unwrap()).map_err(|(code, _)| code);
        assert_eq!(order(r#"{"direction":"shield","amount":5}"#).map(|(command, _)| command), Err("funds"));
        assert_eq!(order(r#"{"direction":"unshield","amount":0}"#).map(|(command, _)| command), Err("amount"));
        let (command, rest) = order(r#"{"direction":"unshield","amount":150000000}"#).unwrap();
        assert_eq!((command, rest), ("unshield", vec![wallet::t_text(&view.t_addrs[0]), "1.5".to_owned()]));
        let home = wallet::t_text(&view.t_addrs[0]);
        let sending = |text: String| super::order(&view, "send", &rpc::parse(&text).unwrap()).map_err(|(code, _)| code);
        let paid = sending(format!(r#"{{"from":"public","to":"{home}","amount":150000000}}"#)).unwrap();
        assert_eq!(paid, ("pay-public", vec![home.clone(), "1.5".to_owned()]));
        assert_eq!(sending(r#"{"from":"public","to":"x","amount":5}"#.into()), Err("address"), "a private address");
        assert_eq!(
            fee(&format!(r#"{{"for":"send","from":"public","to":"{home}","amount":5}}"#)),
            Ok(r#"{"fee":1000}"#.into())
        );
    }
}
