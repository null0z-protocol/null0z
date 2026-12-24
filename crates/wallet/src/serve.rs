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
//! - `relay-state {"name"}` → `{"in_force","registered","bond","until","leaving","own","checks":{"passed","judged",
//!   "drawn","made","owed"},"pay_at"}`: the relay of that name (64 hex digits) as the chain read so far has it.
//!   `in_force` the period's bond; `bond` what the relay's bond holds and `until` the block its term ends at (`null`
//!   with none); `leaving` whether it is then returned and not renewed; `own` whether it is this wallet's; `checks` its
//!   count this period: checks of it passed, reported and drawn, and reports it made and owed; `pay_at` the block the
//!   period's pay comes at.
//! - `relay-mine` → `{"bonds":[{"name","bond","until","leaving"}]}`: this wallet's own live bonds, each with its relay's
//!   name, what it holds, the block its term ends at and whether it is then returned: found from the words alone.
//! - `reach {"port"}` → `{"place","open"}`: the place nodes on the internet see this computer at, with that port, and
//!   whether a connection each made to it there was taken, asked of two of the nodes in use and started with, none on
//!   this computer or its network; `open` only if both say so of one place. The code `nodes` unless two answer.
//! - `relay-owners` → `{"owners":[...]}`: the public addresses free to hold a relay's bond, one for each relay. The
//!   relay signs the one it is given (`node --word <folder> <owner address>`), and what that prints is its word.
//! - `relay-bond {"passphrase","word","amount"[,"direct"]}` → `{"txid"}`: posts that much of the private balance as
//!   the bond of the relay whose `word` it is, as printed; the word names the relay. It is the relay's bond, which comes back to this wallet by itself after its term; `relay-end {"passphrase","name"
//!   [,"direct"]}` → `{"txid"}` has the chain not renew it at its term's end.
//! - `touch` → `{}`, sent on the person's input in the app: it keeps the wallet from locking for `IDLE` and does
//!   nothing else.
//! - `calls` → `{"calls":[...]}`, every call this program answers, locked or not, and `pays_public` when `send`
//!   takes `"from":"public"`: what an app asks before it shows what needs one. A program without it answers `call`.
//! - `unlock {"passphrase"}` → `{"addresses","given"}`, `given` as `addresses` gives it; `lock` → `{}`; `change-passphrase {"passphrase","new"}` → `{}`
//!   seals the words under `new`.
//! - `aside` → `{"name"}`: locks, then moves every file of the wallet into a new folder beside them, `aside-` and the
//!   seconds since 1970 (one more for each such folder there already), the words last, so `new` and `restore` find
//!   room for another; a move cut short is undone, nothing is deleted. `asides` → `{"asides":[{"name","time"}]}`,
//!   oldest first. `back {"name"}` → `{}` moves that folder's files back, the words last, and removes it once empty;
//!   only while none of the wallet's files is here (`exists`), and the wallet stays locked.
//! - `new-address` → `{"index","private":{"whole","short"},"public":{...}}`: the next address not given out, 1 to 3
//!   (0 is the wallet's own), private and public of one index; `addresses` once all are.
//! - `request {"address"[,"amount"][,"memo"]}` → `{"text"}`: a payment request, `nlz:<address>?amount=<NLZ>&memo=`
//!   (the memo's bytes but letters, digits and `-._~` as `%XX`), for a QR code; `send` and `fee` take one as `to`,
//!   its amount and memo then the payment's, and one given beside it must be the same.
//! - `balance` → `{"private","private_ready","ready","ready_in","unlocks","moves_at","public","public_ready","waiting","ripens_at","moving","moves","pending_out",
//!   "height","pays_public","reading"}`: `pays_public` is always `true`, there to say `send` takes `"from":"public"`;
//!   `reading` is `true` from an unlock until the chain is first read, the answer then being the one of where the
//!   wallet last read (the file `last` beside the store), or else the store's, as of its `height`, a little under
//!   it (with no store, `node` until then); `private` less what is sent and not yet mined, which is `pending_out`, and `private_ready` the part of it a payment spends now, as `public_ready` is of `public`;
//!   `public` the same of the public coins, and `public_ready` the part of it a payment spends now, the coins of a
//!   payment on its way and their change left out until it is mined; `ready` the part of it a
//!   payment spends, in the two newest pools; `unlocks` how many more unlocks it takes until every note of an
//!   older pool has moved, a move being made once an unlock, and `ready_in` the seconds until they can be spent, `null`
//!   with none and while that waits for another unlock, which moves the last of them only from the height `moves_at` on
//!   (`null` with none left to move); `waiting` the mining rewards not yet spendable, the first
//!   of them from `ripens_at` (`null` with none), the `height` from which it is; `moving` the notes of a
//!   pool older than the one before, which are spent only once moved (spec: "The pool schedule"); `moves` the notes
//!   the next payment moves first, each in a transaction of its own.
//! - `activity {"from","count"}` → `{"items":[...]}`, newest first, change left out: `kind` (`received`, `sent`,
//!   `mined`, `shielded`, `unshielded`, `moved`, `sent_public` paid from the public coins in the open), `id`, `amount`, `fee`, `height` (`null` while waiting), `memo`, `state`
//!   (`waiting`, `mined`, `dropped`), `to` for what was sent, `ripens_at` for a reward not yet spendable: the
//!   `height` of `balance` from which it is. What was received in the open has the `id` `<txid>:<place>`, a note a
//!   number with no colon, by which an app tells the two.
//! - `addresses` → `{"private":[{"whole","short"}],"public":[{"whole","short"}],"given"}`: `given` the index of the
//!   last address `new-address` gave out, 0 while only the wallet's own is.
//! - `login-ask {"link"}` → `{"site","text","ends","address","index","last"}`, locked or not: what a site's `nlz:login`
//!   link asks, for the person to read, until when, in seconds since 1970, and the address used there last, when;
//!   those three `null` at a site not signed in to, and while locked. `login {"link","passphrase"[,"address"]}` →
//!   `{"to","answer","marks","address","index","last"}`, locked or not: the answer signed, where on the web to send it
//!   as it is, which the app does, and the four numbers the site shows if it asks whether the wallet is the person's.
//!   The address is the one used there last, at a new site one made for it alone, or with `address` that one of the
//!   wallet's own, 0 to 3. `logins` → `{"logins":[{"site","address","index","last"}]}`, the
//!   last used first.
//! - `action-ask {"link"}` → `{"site","ends","address","says"}`, locked or not: who asks in a site's `nlz:action` link,
//!   until when, of which address, and what signing it does, in the wallet's own words, a sentence each. `action
//!   {"link","passphrase"}` → `{"to","answer"}`, locked or not: the answer signed, and where on the web to send it as it
//!   is. An action that goes with a transaction is the error `transaction`.
//! - `fee {"for":"send","to","amount"}` or `{"for":"move","direction","amount"}` → `{"fee"}`.
//! - `send {"passphrase","to","amount","memo"[,"direct"]}`, `to` a private, unified or public address; with
//!   `"from":"public"` the public coins pay a public `to` in the open, the fewest of one address's coins it needs,
//!   from the address that pays with the fewest, the change to an address never used (`wallet pay-public`), and `fee`
//!   takes `from` as `send` does; and
//!   `move {"passphrase","direction":"shield"|"unshield","amount"[,"direct"]}` → `{"txid","txids"}`: an amount more
//!   than one transaction holds goes in several, sent together, `txids` all their IDs, `txid` the first's, and `fee`
//!   is theirs together, with `payments` their number. One stopped part way answers those sent, which stand, with
//!   `left`, the units not paid, and `why`. Each part says `proving` as it begins. Each says what it
//!   waits for as it begins, `{"id":n,"event":"reading"|"chain"|"proving"|"sending"}`: the reading under way, the
//!   chain's last blocks, the proof, the relays. A payment spends the newest pool's notes, or else the pool before's, one pool a payment and its change
//!   kept there, and never moves a note first. `"direct":true` reads for it from and sends it
//!   to the node as it is when three relays cannot be drawn; without it that is the error `relays`.
//! - `move {"passphrase","direction":"pools"[,"now":true]}` → `{}`: the mover's step, as `wallet move` takes it, the
//!   first note `moves` counts moved, one transaction an unlock, a later call doing nothing (spec: "The pool
//!   schedule"); with `now`, as `wallet move now`, every note of an older pool, which ties the moves together. The
//!   wallet keeps no spend key between requests, so the app asks for it after an unlock while `moves` is above 0,
//!   never with a payment.
//! - Events: `{"event":"node","state":"catching_up"|"up_to_date"|"behind"|"unreachable","height","end","peers":null}`
//!   (`end`: catching up, the node's last block once it gave its last headers, else `null`), once each
//!   time it changes (a node tells a wallet nothing of its peers), and `{"event":"locked"}`. `behind`: the node's
//!   chain ends below where this wallet last read, as a node still catching up does; the store's view is kept and
//!   the node asked again. `{"event":"arriving","arriving":[...]}`, the list `balance` gives, each time it changes.
//! - `balance`'s `arriving`: public payments no block holds yet that a relay signed, each `{"txid","amount","sent",
//!   "signed","relays","confirmed"}`: to the wallet, or `sent` by it, and then its line in `activity` has the last three
//!   too; one to the wallet itself is `sent` alone. `signed` of the `relays` registered signed it, and it is `confirmed` once they hold more
//!   than two thirds of the coins bonded. Not in `public` until a block holds it.
//!
//! Amounts are whole units, 10^-8 NLZ. Error codes: `locked`, `passphrase`, `words`, `funds`, `moving` (the two
//! newest pools hold too little until older notes move), `processor` (an arm64 processor without PMULL, the one
//! line before the program ends), `address`, `addresses`, `amount`, `memo`, `relays`, `waits`, `node`, `exists`, `name`, `port`,
//! `nodes`, `link`, `ended`, `call`.
//! `waits` is `send`'s or `move`'s when the payment may have left and the node or relay did not say it has it: the
//! wallet lists it, keeps what it spends and sends it again, so asking for it again would pay twice.
//! When standard input closes the process wipes what it holds and ends at once, a following under way or not.
//! Provisional.

use crate::rpc::lock as held;
use crate::{
    ADDRESSES, END, Followed, HALT, NEXT, PAUSE, REACHED, Reader, SERVING, TOR, again, chain, connect, kept, moved,
    random, send, short, site, tag, waiting, written,
};
use coinbase::Bonds;
use hash::Digest;
use keys::Seed;
use peer::Message;
use rpc::{Json, quote};
use std::collections::HashSet;
use std::fmt::Write as _;
use std::io::{self, ErrorKind, Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};
use wallet::arriving::{Arriving, Words};
use wallet::{Ledger, Node, Received, Sent};
use zeroize::{Zeroize, Zeroizing};

/// How long the wallet stays unlocked with no request.
const IDLE: Duration = Duration::from_secs(600);
/// How often it follows the node.
const EVERY: Duration = Duration::from_secs(10);
/// How long the view and link a following leaves pay in the open as they are: a block's time on the public test
/// network, so a following held up by a node's slow answer does not send the payment the long way. An older view
/// risks only a refusal: a coin spent since by another program is refused by the chain, and the store's payments are
/// taken into the view first.
const FRESH: Duration = Duration::from_secs(60);
/// The mean time between the packets it sends that hold no payment, while it runs: locked or not, once the chain was
/// read (`wallet::cover`). Provisional.
const COVER: Duration = Duration::from_secs(600);
/// How often [`Service::watch`] looks.
const TICK: Duration = Duration::from_millis(500);
/// The relays as `cover` draws them: the bonds, each relay's name, owner and height registered, the chain's height and
/// the first relays the wallet keeps.
type Relays = (Bonds, Vec<([u8; 32], keys::TAddr, u64)>, u64, Vec<[u8; 32]>);
/// Every call this program answers, which `calls` lists so an app asks what it may use.
#[rustfmt::skip]
const CALLS: [&str; 32] = [
    "new", "restore", "unlock", "lock", "change-passphrase", "touch", "new-address", "request", "aside", "asides", "back",
    "balance", "activity", "addresses", "fee", "send", "move", "calls", "use-node", "words-match", "relay-state",
    "relay-mine", "relay-owners", "reach", "relay-bond", "relay-end", "pays_public", "login-ask", "login", "logins",
    "action-ask", "action",
];
/// The longest request, in bytes.
const LONGEST: usize = 1 << 16;

/// What an answer holds: its `ok` object, or the error's code and why.
pub type Answer = Result<Zeroizing<String>, Wrong>;
/// An error's code and why.
pub type Wrong = (&'static str, String);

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
        writing: Mutex::new(()),
        last: Mutex::new(Instant::now()),
        relays: Mutex::new(None),
        told: Mutex::new(String::new()),
        words_on: Mutex::default(),
        link: Mutex::new(None),
        listening: std::sync::atomic::AtomicBool::new(false),
        reading: std::sync::atomic::AtomicBool::new(false),
        done: std::sync::atomic::AtomicBool::new(false),
    };
    std::thread::scope(|scope| {
        scope.spawn(|| service.watch());
        scope.spawn(|| service.listen());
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
    /// Held, under `following`, while a following writes the store or the list of what was sent, and by a payment
    /// from a fresh following's view (`Service::paid_ready`), which takes this alone: so it waits for a following's
    /// writing, never for its questions to the node, which may go unanswered for a minute.
    writing: Mutex<()>,
    /// When the last request came.
    last: Mutex<Instant>,
    /// The relays by the chain as last followed, the heights they registered from and its height, all that cover
    /// takes: kept while locked, since any node knows them.
    relays: Mutex<Option<Relays>>,
    /// The last `node` event, so each is told once.
    told: Mutex<String>,
    /// The relays' words on public payments, and what they name.
    words_on: Mutex<Words>,
    /// The link a following ended with, for the listener to take, and whether it listens on one.
    link: Mutex<Option<Node<TcpStream>>>,
    listening: std::sync::atomic::AtomicBool,
    /// Whether the node is being followed, which a payment may stop.
    reading: std::sync::atomic::AtomicBool,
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
    /// The chain as the last following before this unlock ended, kept in the file `last` beside the store: what
    /// `balance` and `activity` answer until this unlock's first following ends, the store's view lagging by up to
    /// `SETTLED` and `STEP` blocks. Nothing is paid from it.
    last: Option<Ledger>,
    /// The release's state, for a wallet with a birthday whose store holds no view yet: it answers the balance,
    /// the activity and what arrives until there is a view, and nothing that needs the chain as it is now.
    early: Option<Ledger>,
    /// Whether a payment was asked for since the unlock: only the first may go from the store's view.
    went: bool,
    /// Whether the mover's step moved anything since the unlock: with no `now` it does once, however often asked.
    moved: bool,
    /// The link the last following left and when it ended, for a payment in the open (`Service::ready`).
    ready: Option<(Instant, Node<TcpStream>)>,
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
            // otherwise keep it open for good.
            if !matches!(request.get("call").text(), Some("balance" | "activity" | "addresses")) {
                *held(&self.last) = Instant::now();
            }
            let id = request.get("id").number();
            let answer = match id {
                Some(id) => self.answered(id, &request),
                None => Err(wrong("call", "a request is an object with a number for its id")),
            };
            // A payment refused leaves its call and the code in the log. Never why: that may hold amounts, and the app
            // keeps the log unsealed.
            if let (Some(call @ ("send" | "move")), Err((code, _))) = (request.get("call").text(), &answer) {
                eprintln!("{call} refused: {code}");
            }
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
            // A wallet made here was paid nothing before: with no checkpoint its birthday is the first block.
            Some("new") => self.made(None, passphrase()?, Some(wallet::born_now().unwrap_or(0))),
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
            Some("aside") => self.aside(),
            Some("asides") => asides(self.store),
            Some("back") => self.back(text("name").unwrap_or_default()),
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
            Some("relay-mine") => self.viewed(|view, _| Ok(mine(view))),
            Some("reach") => {
                let port = request.get("port").number().and_then(|port| u16::try_from(port).ok()).filter(|p| *p > 0);
                let port = port.ok_or_else(|| wrong("port", "a port is a number from 1 to 65535"))?;
                let nodes = format!("{},{}", held(&self.node), self.started);
                reached(&nodes, port).ok_or_else(|| wrong("nodes", "no node on the internet answered"))
            }
            Some("relay-owners") => self.viewed(|view, reader| {
                let waiting = crate::sent_bonds(&reader.key, self.store);
                let owners: Vec<_> =
                    crate::owners(view, &waiting).iter().map(|owner| quote(&wallet::t_text(owner))).collect();
                Ok(Zeroizing::new(format!(r#"{{"owners":[{}]}}"#, owners.join(","))))
            }),
            // What the person does in the app, told so the wallet stays open while they read.
            Some("touch") => Ok(Zeroizing::new("{}".into())),
            Some("request") => asked(request),
            Some("balance") => {
                let open = held(&self.open).as_ref().map(|open| (!open.read, open.moved));
                let (reading, moved) = open.unwrap_or_default();
                self.shown(|view, reader| Ok(balance(view, reader, reading, moved, &self.arriving(view))))
            }
            Some("activity") => {
                let (from, count) = (request.get("from").number().unwrap_or(0), request.get("count").number());
                self.shown(|view, reader| {
                    Ok(activity(view, home(reader), (from, count.unwrap_or(50)), &self.arriving(view)))
                })
            }
            Some(call) if site::CALLS.contains(&call) => self.site(call, request, passphrase),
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
            Some(call @ ("send" | "move" | "relay-bond" | "relay-end")) => {
                let seed = self.seed(passphrase()?)?;
                let opened = requested(request)?;
                let (command, rest) = self.viewed(|view, _| order(view, call, opened.as_ref().unwrap_or(request)))?;
                ASKED.store(id, Ordering::Relaxed);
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

    /// The answer to `call`, one of [`site::CALLS`]: none opens the wallet, and `logins` alone needs it open.
    fn site<'a>(&self, call: &str, request: &Json, passphrase: impl Fn() -> Result<&'a str, Wrong>) -> Answer {
        let link = request.get("link").text().unwrap_or_default();
        match call {
            "login-ask" => {
                let open = held(&self.open);
                site::asked(link, open.as_ref().map(|open| &*open.reader.key), self.store)
            }
            "login" => {
                let own = match request.get("address") {
                    Json::Null => None,
                    own => {
                        let own = own.number().and_then(|own| u32::try_from(own).ok()).filter(|own| *own < ADDRESSES);
                        Some(own.ok_or_else(|| wrong("address", "the wallet's own addresses are 0 to 3"))?)
                    }
                };
                site::asked(link, None, self.store)?;
                let answer = site::login(&*self.seed(passphrase()?)?, self.store, link, own)?;
                if let Some(open) = held(&self.open).as_ref() {
                    open.reader.watch(self.store);
                }
                Ok(answer)
            }
            "action-ask" => site::action_asked(link),
            "action" => {
                site::action_asked(link)?;
                site::act(&*self.seed(passphrase()?)?, link)
            }
            _ => {
                let open = held(&self.open);
                let reader = &open.as_ref().ok_or_else(|| wrong("locked", "the wallet is locked"))?.reader;
                Ok(site::listed(&reader.key, self.store))
            }
        }
    }

    /// Every file this program keeps for the wallet, the words last: what `aside` and `back` move.
    fn files(&self) -> [PathBuf; 12] {
        let store = self.store;
        [
            store.to_path_buf(),
            store.with_extension("new"),
            wallet::birthday_file(store),
            store.with_extension("given"),
            store.with_extension("last"),
            store.with_extension("sent"),
            store.with_extension("logins"),
            crate::beside(store),
            crate::rpc::beside(store, "firsts"),
            crate::rpc::beside(store, "firsts.new"),
            self.words.with_extension("new"),
            self.words.clone(),
        ]
    }

    /// Locks the wallet and moves its files into a new folder beside them: the folder's name.
    fn aside(&self) -> Answer {
        self.shut();
        // A payment in the open from the last following's view holds `writing` alone while it keeps what it sent.
        let (_one, _write) = (held(&self.following), held(&self.writing));
        let here: Vec<_> = self.files().into_iter().filter(|file| file.exists()).collect();
        if here.is_empty() {
            return Err(wrong("words", "no wallet here"));
        }
        let since = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
        let mut time = since.map_or(0, |since| since.as_secs());
        let folder = loop {
            let folder = self.store.with_file_name(format!("aside-{time}"));
            match std::fs::create_dir(&folder) {
                Ok(()) => break folder,
                Err(e) if e.kind() == ErrorKind::AlreadyExists => time += 1,
                Err(e) => return Err(failed(&e)),
            }
        };
        let moves: Vec<_> = here.into_iter().map(|file| (file.clone(), folder.join(named(&file)))).collect();
        if let Err(e) = carried(&moves) {
            let _ = std::fs::remove_dir(&folder);
            return Err(e);
        }
        Ok(Zeroizing::new(format!(r#"{{"name":"aside-{time}"}}"#)))
    }

    /// Moves the files of the folder `name` that `aside` made back beside the store, locked, where none of them is.
    fn back(&self, name: &str) -> Answer {
        aside_time(name).ok_or_else(|| wrong("name", "not a folder aside made"))?;
        self.shut();
        let (_one, _write) = (held(&self.following), held(&self.writing));
        let files = self.files();
        if files.iter().any(|file| file.exists()) {
            return Err(wrong("exists", "a wallet is here: set it aside first"));
        }
        let folder = self.store.with_file_name(name);
        let moves: Vec<_> = files.into_iter().map(|file| (folder.join(named(&file)), file)).collect();
        let moves: Vec<_> = moves.into_iter().filter(|(from, _)| from.exists()).collect();
        if moves.is_empty() {
            return Err(wrong("name", "no wallet in that folder"));
        }
        carried(&moves)?;
        let _ = std::fs::remove_dir(&folder);
        Ok(Zeroizing::new("{}".into()))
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
        reader.watch(self.store);
        let kept = |file: &Path| {
            let view = wallet::stored(&reader.key, &std::fs::read(file).ok()?)?;
            let mut view = Ledger::decode(reader.viewer.clone(), &view)?;
            view.sites = Arc::clone(&reader.sites);
            Some(view)
        };
        let (view, early) = match kept(self.store) {
            Some(kept) => (Some(kept), None),
            None => (None, born(&reader, self.store)),
        };
        let last = kept(&self.store.with_extension("last"));
        let last = last.filter(|last| view.as_ref().is_none_or(|view| last.end.height > view.end.height));
        // A following stopped by the last lock ends at its next block: it has, once this is held, so clearing the
        // flag lets no read go on with the keys of before.
        let _one = held(&self.following);
        HALT.store(false, Ordering::Relaxed);
        *held(&self.open) =
            Some(Open { reader, view, early, last, read: false, went: false, moved: false, ready: None });
        held(&self.told).clear();
    }

    /// Wipes what reading takes, and stops a following under way, which holds a copy of it:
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

    /// [`Service::viewed`], or of the release's state while a wallet made here has no view yet: what such a wallet
    /// holds, which is nothing, and what arrives for it.
    fn shown<T>(&self, then: impl FnOnce(&Ledger, &Reader) -> Result<T, Wrong>) -> Result<T, Wrong> {
        let open = held(&self.open);
        let open = open.as_ref().ok_or_else(|| wrong("locked", "the wallet is locked"))?;
        let last = open.last.as_ref().filter(|_| !open.read);
        let view = last.or(open.view.as_ref()).or(open.early.as_ref());
        then(view.ok_or_else(|| wrong("node", "the chain is not read yet"))?, &open.reader)
    }

    /// Makes, proves and sends the payment `command` with `rest`, as the command of that name does: its ID.
    fn paid(&self, seed: &Seed, command: &str, rest: &[String], direct: bool) -> Answer {
        // A payment handed to the node directly needs a link of its own, to hear a refusal.
        if !direct && let Some(answer) = self.paid_ready(seed, command, rest) {
            return answer;
        }
        // The session's first payment asked for while the chain is still read goes from the store's view, saved at
        // a step's block, so it waits for no reading: one under way stops and starts again after it. So does one
        // under way once the wallet has a view of the chain's end to pay by; a move of older coins never does. A
        // refusal is told, never made again on another root (spec: "Wallets").
        let (first, read) = held(&self.open)
            .as_mut()
            .map_or((false, false), |open| (!open.read && !std::mem::replace(&mut open.went, true), open.read));
        // Every wait is told as it begins: a payment that waited five minutes with no word looked like one lost.
        step("reading");
        PAUSE.store(first || read && self.reading.load(Ordering::Relaxed), Ordering::Relaxed);
        NEXT.store(true, Ordering::Relaxed);
        let (_one, _write) = (held(&self.following), held(&self.writing));
        PAUSE.store(false, Ordering::Relaxed);
        NEXT.store(false, Ordering::Relaxed);
        step("chain");
        let reader = held(&self.open).as_ref().map(|open| Arc::clone(&open.reader));
        let reader = reader.ok_or_else(|| wrong("locked", "the wallet is locked"))?;
        let nodes = held(&self.node).clone();
        let at = nodes.split(',').next().unwrap_or(&nodes);
        // Change goes to an address never used, and the store's view may not have the last one used.
        let first = first && !matches!(command, "pay-public" | "shield");
        let kept = if first && self.unread() {
            kept(&reader, self.store, at, None).unwrap_or_else(|_| None)
        } else {
            self.onward(&reader, false)
        };
        // Each step on standard error, which the app may time: a payment's wait is measured, not guessed.
        let mut followed = if let Some(kept) = kept {
            eprintln!("paying from a view at hand");
            kept
        } else {
            eprintln!("reading the chain");
            chain(&reader, self.store, &nodes, &[], !direct).map_err(|e| unreached(&e))?
        };
        followed.1.direct |= direct;
        let rest: Vec<&str> = rest.iter().map(String::as_str).collect();
        // A payment never moves a note first; what waits to move is the refusal's reason.
        let (before, height) = (followed.0.sent.clone(), followed.0.end.height);
        step("proving");
        let sent = send(command, &rest, seed, &reader, self.store, followed);
        let went = self.went(&reader, &before, height);
        answered(sent, went)
    }

    /// A payment in the open from the last following's view (`Service::ready`), or `None` if there is none to take:
    /// made, signed and stamped at once, and kept and sent under `writing`, so it waits for no following's questions
    /// to the node, only for a following's own writing of the store.
    fn paid_ready(&self, seed: &Seed, command: &str, rest: &[String]) -> Option<Answer> {
        let ([file, amount], "pay-public") = (rest, command) else { return None };
        let reader = held(&self.open).as_ref().map(|open| Arc::clone(&open.reader))?;
        let followed = self.ready(&reader)?;
        if let Some(open) = held(&self.open).as_mut() {
            open.went = true;
        }
        eprintln!("paying from the last following's view");
        step("proving");
        let (before, height) = (followed.0.sent.clone(), followed.0.end.height);
        let made = crate::public_made(seed, &reader, &followed.0, file, amount);
        let sent = made.and_then(|made| {
            NEXT.store(true, Ordering::Relaxed);
            let _write = held(&self.writing);
            NEXT.store(false, Ordering::Relaxed);
            step("sending");
            let (ledger, mut node, saved) = followed;
            crate::public_sent(&reader, self.store, (&ledger, &mut node, saved), made)
        });
        let went = self.went(&reader, &before, height);
        Some(answered(sent, went))
    }

    /// The view and the link the last following left, if it ended within `FRESH`, with the store's list of what was
    /// sent taken in as `kept` takes it: a payment in the open goes from them at once and asks the node nothing
    /// (spec: "Wallets"). A following runs every `EVERY` and checks that its view ends on the node's chain, so the
    /// view is that check `FRESH` old at most: one whose last block a reorganization took, or whose coins another
    /// wallet of these words spent meanwhile, gives a payment that is not mined, as one made a block earlier would.
    /// A payment in the open has no anchor, so nothing else of the view goes stale in that time. Taken, so a link
    /// serves one payment.
    fn ready(&self, reader: &Arc<Reader>) -> Option<Followed> {
        let saved = std::fs::read(self.store).ok().and_then(|sealed| wallet::stored(&reader.key, &sealed))?;
        let stored = Ledger::decode(reader.viewer.clone(), &saved)?;
        let mut open = held(&self.open);
        let open = open.as_mut().filter(|open| open.read && Arc::ptr_eq(&open.reader, reader))?;
        let (_, node) = open.ready.take().filter(|(at, _)| at.elapsed() < FRESH)?;
        let mut view = open.view.as_ref()?.copied()?;
        view.sent_since(&stored);
        Some((view, node, Some(saved)))
    }

    /// Whether the chain is not read yet since the unlock. A payment asks once it holds `following`: what it waited for
    /// may have read it, and one made from the store's view then would be listed below what the open view takes in
    /// (`Ledger::sent_since`).
    fn unread(&self) -> bool {
        held(&self.open).as_ref().is_some_and(|open| !open.read)
    }

    /// The view of the last reading brought to the chain's end, so nothing is read twice, or `None` to read from the
    /// store on, as when there is none yet. A payment takes the first node that has the view's last block, which one
    /// that stands still lacks from the next block on. A reading asks `all` the nodes and takes the most work, and if
    /// one that answers has not that block, the chains are read from the store on and compared.
    fn onward(&self, reader: &Reader, all: bool) -> Option<Followed> {
        let nodes = held(&self.node).clone();
        let mut most = None::<Followed>;
        for at in nodes.split(',') {
            // A copy, so the view goes on answering meanwhile.
            let view = held(&self.open).as_ref().filter(|open| open.read)?.view.as_ref()?.copied()?;
            match kept(reader, self.store, at, Some(view)) {
                Ok(Some(followed)) if !all => return Some(followed),
                Ok(Some(followed)) if most.as_ref().is_none_or(|most| followed.0.end.total > most.0.end.total) => {
                    most = Some(followed);
                }
                Ok(None) if all => return None,
                // Stopped by a payment or a lock: no other node is asked.
                Err(e) if e.kind() == ErrorKind::Interrupted => return None,
                _ => {}
            }
        }
        most
    }

    /// Takes into the open view what the store says was sent, so a payment shows at once and not from the next
    /// following: also one whose sending ended in an error. Returns whether anything was sent at `height` or
    /// later that is not in `before`, or true if the store does not say.
    fn went(&self, reader: &Arc<Reader>, before: &[Sent], height: u64) -> bool {
        let stored = std::fs::read(self.store).ok().and_then(|sealed| wallet::stored(&reader.key, &sealed));
        let Some(stored) = stored.and_then(|saved| Ledger::decode(reader.viewer.clone(), &saved)) else { return true };
        let mut open = held(&self.open);
        let open = open.as_mut().filter(|open| Arc::ptr_eq(&open.reader, reader));
        if let Some(view) = open.and_then(|open| open.view.as_mut()) {
            view.sent_since(&stored);
        }
        stored.sent.iter().any(|sent| sent.at >= height && before.iter().all(|of| of.key != sent.key))
    }

    /// The mover's step, as `wallet move` takes it: the first note due moved. The wallet keeps no spend key
    /// between requests, so the app asks for it.
    fn pools(&self, seed: &Seed, now: bool) -> Answer {
        let (_one, _write) = (held(&self.following), held(&self.writing));
        let reader = held(&self.open).as_ref().map(|open| Arc::clone(&open.reader));
        let reader = reader.ok_or_else(|| wrong("locked", "the wallet is locked"))?;
        let nodes = held(&self.node).clone();
        let followed = chain(&reader, self.store, &nodes, &[], true).map_err(|e| unreached(&e))?;
        // Never a run of moves, which would show the notes are one wallet's: an app that asks again at once, the
        // count of notes due having fallen, gets no other.
        let any = !followed.0.due().is_empty();
        let again = held(&self.open).as_ref().is_some_and(|open| open.moved);
        let (before, height) = (followed.0.sent.clone(), followed.0.end.height);
        let ended = if again && !now { Ok(followed) } else { moved(seed, &reader, self.store, &nodes, followed, now) };
        // This unlock's move is made once one may have left; a move refused before that leaves it to ask for again.
        let made = if ended.is_ok() { any } else { self.went(&reader, &before, height) };
        if let Some(open) = held(&self.open).as_mut().filter(|open| Arc::ptr_eq(&open.reader, &reader)) {
            open.moved |= made;
        }
        let followed = ended.map_err(|e| refused(&e))?;
        if let Some(open) = held(&self.open).as_mut().filter(|open| Arc::ptr_eq(&open.reader, &reader)) {
            (open.view, open.read) = (Some(followed.0), true);
        }
        Ok(Zeroizing::new("{}".to_owned()))
    }

    /// Follows the node every `EVERY`, and at once after an unlock; locks after `IDLE` with no request but reads.
    fn watch(&self) {
        // What was followed last is kept as a weak pointer, and a following under way stops at its next block
        // when the wallet locks (`shut`), so a lock wipes the keys at once.
        let (mut last, mut seen) = (None::<Instant>, Weak::<Reader>::new());
        while !self.done.load(Ordering::Relaxed) {
            std::thread::sleep(TICK);
            let odds = u64::try_from(COVER.as_millis() / TICK.as_millis()).unwrap_or(u64::MAX);
            if random::<8>().is_ok_and(|lot| u64::from_le_bytes(*lot).is_multiple_of(odds)) {
                self.cover();
            }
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

    /// Sends a packet that holds no payment, on a thread of its own: it takes a few seconds. One that does not go is
    /// let go: the next is soon.
    fn cover(&self) {
        let Some((relays, since, height, kept)) = held(&self.relays).clone() else { return };
        let nodes = held(&self.node).clone();
        std::thread::spawn(move || {
            // Asked anew, since a relay's key for packets is another each day.
            let notices = nodes.split(',').find_map(|at| connect(at).ok()?.notices().ok())?;
            let proxy = TOR.get().map(String::as_str);
            wallet::cover(notices, &relays, &kept, &since, height, &*random().ok()?, proxy).ok()
        });
    }

    /// Follows the node, sends again what is sent and not mined, and keeps the chain if the wallet is still the
    /// one unlocked.
    fn follow(&self) {
        let _one = held(&self.following);
        self.reading.store(true, Ordering::Relaxed);
        self.followed();
        self.reading.store(false, Ordering::Relaxed);
    }

    /// [`Service::follow`], while nothing else does.
    fn followed(&self) {
        let open = held(&self.open).as_ref().map(|open| (Arc::clone(&open.reader), !open.read));
        let Some((reader, fresh)) = open else { return };
        if fresh {
            self.event("catching_up", None);
        }
        // From the store on only when a newer view is due there, since that reads its blocks again.
        let onward = self.onward(&reader, true).filter(|(view, _, stored)| {
            let stored = stored.as_ref().and_then(|stored| Ledger::decode(reader.viewer.clone(), stored));
            let due = view.end.height.checked_sub(1).and_then(wallet::saved_at);
            stored.is_some_and(|stored| due.is_none_or(|due| stored.end.height > due))
        });
        // A long read tells how far it has come each second, so the app shows a height while it catches up.
        let read = std::sync::atomic::AtomicBool::new(false);
        END.store(0, Ordering::Relaxed);
        let read_on = || {
            std::thread::scope(|scope| {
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
                // A reading from the store on saves as it goes.
                let followed = {
                    let _write = held(&self.writing);
                    chain(&reader, self.store, &nodes, &[], false)
                };
                read.store(true, Ordering::Relaxed);
                followed
            })
        };
        let followed = onward.map_or_else(read_on, Ok);
        let (mut view, mut node, _) = match followed {
            Ok(followed) => followed,
            // Stopped by a lock: the node is as it was, and the app was told `locked`.
            Err(e) if e.kind() == ErrorKind::Interrupted => return,
            // The node is still catching up to where this wallet read: it is asked again, the store's view kept.
            Err(e) if e.kind() == ErrorKind::WouldBlock => return self.event("behind", None),
            Err(_) => return self.event("unreachable", None),
        };
        // From here the store is written.
        let _write = held(&self.writing);
        self.sent_again(&reader, &mut view, &mut node);
        *held(&self.relays) = Some((view.relays.bonds.clone(), view.since(), view.end.height, node.firsts.clone()));
        let height = view.end.height;
        let before = self.arriving(&view);
        {
            let mut words = held(&self.words_on);
            words.knows(&node.notices);
            let gone: HashSet<_> = view.gone.iter().map(|(_, coin)| coin).collect();
            words.settle(height, |coin| gone.contains(coin));
        }
        let after = self.arriving(&view);
        // What the next unlock shows until it has read the chain again, written only when a block came: a following
        // every few seconds would wear the disk and stamp the file with each of them. One that cannot be written
        // leaves the store's view to show.
        let shown = held(&self.open).as_ref().and_then(|open| open.view.as_ref().map(|shown| shown.end.id));
        if shown != Some(view.end.id) {
            let last = random::<12>().map(|nonce| wallet::store(&reader.key, &view.encode(), *nonce));
            let at = self.store.with_extension("last");
            if let Err(e) = last.and_then(|last| crate::alone(self.store, || crate::replace(self.store, &at, &last))) {
                eprintln!("{e}");
            }
        }
        // The first following's link is listened on; each after it is left for a payment in the open.
        let (listening, mut node) = (self.listening.swap(true, Ordering::Relaxed), Some(node));
        if let Some(open) = held(&self.open).as_mut().filter(|open| Arc::ptr_eq(&open.reader, &reader)) {
            (open.view, open.read, open.last) = (Some(view), true, None);
            if listening {
                open.ready = node.take().map(|node| (Instant::now(), node));
            }
        }
        self.event("up_to_date", Some(height));
        if after != before {
            tell(&format!(r#"{{"event":"arriving","arriving":{}}}"#, listed(&after)));
        }
        if !listening {
            *held(&self.link) = node;
        }
    }

    /// A following's first writing, under `writing`: its view takes in what a payment made while it asked the node
    /// sent, so `again`, which keeps only the payments the view lists, does not drop that one; then
    /// what is sent and not mined goes again.
    fn sent_again(&self, reader: &Reader, view: &mut Ledger, node: &mut Node<TcpStream>) {
        let stored = std::fs::read(self.store).ok().and_then(|sealed| wallet::stored(&reader.key, &sealed));
        if let Some(stored) = stored.and_then(|stored| Ledger::decode(reader.viewer.clone(), &stored)) {
            view.sent_since(&stored);
        }
        // A payment sent again goes by the relays, also after one sent directly: that choice was for the one payment,
        // and one that went by relays, handed to the node as it is, would show whose it was. A refusal
        // here is no sign of the node.
        let nodes = held(&self.node).clone();
        if let Err(e) = again(&reader.key, self.store, view, (node, &nodes)) {
            eprintln!("{e}");
        }
    }

    /// Listens for the relays' words on the link each following leaves, while the wallet is unlocked: so a payment
    /// shows as the relays sign it, not at the next following.
    fn listen(&self) {
        while !self.done.load(Ordering::Relaxed) {
            std::thread::sleep(Duration::from_millis(500));
            let Some(mut node) = held(&self.link).take() else { continue };
            // A link that ends is no news: the next following leaves another.
            let _ = node.listen(|message| self.arrived(message));
            self.listening.store(false, Ordering::Relaxed);
        }
    }

    /// Takes what the node said, and tells the app if it changed a payment to the wallet. Returns the payments to ask
    /// the node for, `None` once the wallet is locked.
    fn arrived(&self, message: Message) -> Option<Vec<Digest>> {
        if !matches!(message, Message::Lock(_) | Message::Have(_) | Message::Tx(..)) {
            return held(&self.open).is_some().then(Vec::new);
        }
        let open = held(&self.open);
        let open = open.as_ref()?;
        // A wallet made here sees what arrives before its chain is read, against the release's state: relays
        // registered since are not known to it, so their words count for nothing until then.
        let Some(view) = open.view.as_ref().or(open.early.as_ref()) else { return Some(vec![]) };
        let before = self.arriving(view);
        let mut words = held(&self.words_on);
        let mut asks = vec![];
        match message {
            Message::Lock(word) => asks = words.take(*word, view.end.height, &view.bonded_now()),
            Message::Have(id) if words.lacks(&id) => asks.push(id),
            Message::Tx(tx, _) => words.came(&tx),
            _ => {}
        }
        drop(words);
        let after = self.arriving(view);
        if after != before {
            tell(&format!(r#"{{"event":"arriving","arriving":{}}}"#, listed(&after)));
        }
        Some(asks)
    }

    /// The public payments on their way to the wallet of `view`, or sent by it.
    fn arriving(&self, view: &Ledger) -> Vec<Arriving> {
        let waiting = view.paid.iter().filter(|paid| paid.open && paid.mined.is_none());
        let sent: Vec<_> = waiting.map(|paid| (paid.nullifier, paid.amount)).collect();
        let sites = held(&view.sites).iter().map(|(_, address)| *address).collect::<Vec<_>>();
        held(&self.words_on).to(&[&view.t_addrs[..], &sites].concat(), &sent, &view.bonded_now())
    }

    /// Tells the node's state, if it is not what was told last.
    fn event(&self, state: &str, height: Option<u64>) {
        // Catching up, the last block the node has, once the node gave its last headers: how far the reading is.
        let end =
            Some(END.load(Ordering::Relaxed)).filter(|&end| state == "catching_up" && height.is_some() && end > 0);
        let [height, end] = [height, end].map(|at| at.map_or("null".into(), |at| at.to_string()));
        let line = format!(r#"{{"event":"node","state":"{state}","height":{height},"end":{end},"peers":null}}"#);
        let mut told = held(&self.told);
        if *told != line {
            tell(&line);
            *told = line;
        }
    }
}

/// The balance: what is spendable less what is sent and not mined, the public coins, the rewards not yet
/// spendable with the first block one of them can be spent at (`null` with none), and what is out. `used`: this
/// unlock's move is made.
fn balance(view: &Ledger, reader: &Reader, reading: bool, used: bool, arriving: &[Arriving]) -> Zeroizing<String> {
    let plain = || view.notes.iter().filter(|(coin, _)| view.own(coin) && coin.note.lock.is_none());
    let current = |coin: &wallet::Owned| !money::sealed(coin.pool, view.end.height);
    let all: u64 = plain().filter(|(coin, _)| current(coin)).map(|(coin, _)| coin.note.value).sum();
    let moving: u64 = plain().filter(|(coin, _)| !current(coin)).map(|(coin, _)| coin.note.value).sum();
    let moves = view.due().len();
    let out = pending_out(view, reader);
    let waiting: u64 = view.ripening().iter().map(|(value, _)| value).sum();
    let ripens_at = view.ripening().iter().map(|(_, matures_at)| matures_at + 1).min();
    let ripens_at = ripens_at.map_or_else(|| "null".to_owned(), |at| at.to_string());
    let height = view.end.height;
    // The coins waiting payments spend count for what will come back of them, as notes do, and are not ready.
    let public_ready: u64 = view.loose().map(|coin| coin.value).sum();
    let held = wallet::total(&view.public).unwrap_or(u64::MAX).saturating_sub(public_ready);
    let open = view.paid.iter().filter(|paid| view.waits(paid));
    let open: u64 = open.filter(|paid| paid.open || paid.public).map(|paid| paid.amount + paid.fee).sum();
    let public = public_ready + held.saturating_sub(open);
    // Both pools a payment spends are ready: only a note of an older pool waits to move.
    let private = all.saturating_sub(out);
    let ready = private;
    // What a payment spends now: the notes of both pools no waiting payment spends, its change not back yet.
    let private_ready: u64 = plain()
        .filter(|(coin, _)| current(coin) && view.unsent(&coin.nullifier))
        .map(|(coin, _)| coin.note.value)
        .sum();
    // A note of an older pool moves from its drawn height on, one an unlock, and is spendable from the block after its
    // move's. This unlock still has its move if none is made and one is due.
    let by = view.moved_by();
    let unlocks = by.map_or(0, |(_, left)| left - usize::from(!used && moves > 0));
    // With another unlock to wait for no time is true; with none left to move, the last is on its way.
    let sent = |coin: &wallet::Owned| !view.unsent(&coin.nullifier);
    let last = by.is_some() || plain().any(|(coin, _)| !current(coin) && sent(coin));
    let moves_at = by.map_or_else(|| "null".to_owned(), |(at, _)| at.to_string());
    let ready_in = (unlocks == 0 && last).then_some(2 * chain::TARGET);
    let ready_in = ready_in.map_or_else(|| "null".to_owned(), |seconds| seconds.to_string());
    Zeroizing::new(format!(
        r#"{{"private":{private},"ready":{ready},"ready_in":{ready_in},"unlocks":{unlocks},"moves_at":{moves_at},"private_ready":{private_ready},"public":{public},"public_ready":{public_ready},"waiting":{waiting},"ripens_at":{ripens_at},"moving":{moving},"moves":{moves},"pending_out":{out},"height":{height},"pays_public":true,"arriving":{},"reading":{reading}}}"#,
        listed(arriving)
    ))
}

/// The public payments on their way, as `balance` and the event give them: `txid` in the form `send` answers with, by
/// which an app finds its own.
fn listed(arriving: &[Arriving]) -> String {
    let one = |to: &Arriving| {
        let (tx, Arriving { amount, sent, signed, relays, confirmed, .. }) = (rpc::hex(&to.tx), to);
        format!(
            r#"{{"txid":"{tx}","amount":{amount},"sent":{sent},"signed":{signed},"relays":{relays},"confirmed":{confirmed}}}"#
        )
    };
    format!("[{}]", arriving.iter().map(one).collect::<Vec<_>>().join(","))
}

/// What the wallet sent from its notes and is not yet mined, with the fees: a shielding, which pays address 0,
/// spends none of them.
fn pending_out(view: &Ledger, reader: &Reader) -> u64 {
    let home = home(reader);
    let out = view.paid.iter().filter(|paid| view.waits(paid));
    out.filter(|paid| Some(paid.owner) != home && !paid.open).map(|paid| paid.amount + paid.fee).sum()
}

/// The owner tag of address 0, which a shielding pays.
fn home(reader: &Reader) -> Option<Digest> {
    reader.viewer.addresses().first().map(|address| address.owner)
}

/// The wallet's history, newest first, from `from` and `count` long. A payment from the notes to `home`, address 0,
/// is a move between the wallet's own pools (or a saving): one `moved` line, the note it made left out.
fn activity(
    view: &Ledger,
    home: Option<Digest>,
    (from, count): (u64, u64),
    arriving: &[Arriving],
) -> Zeroizing<String> {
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
    // The newest first, as the sort below leaves those of one height.
    for paid in view.paid.iter().rev() {
        let (state, at) = match paid.mined {
            Some(at) => ("mined", at),
            None if view.waits(paid) => ("waiting", u64::MAX),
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
        let by = arriving.iter().find(|to| to.sent && paid.mined.is_none() && to.tx == paid.nullifier);
        let by = by.map_or_else(String::new, |Arriving { signed, relays, confirmed, .. }| {
            format!(r#","signed":{signed},"relays":{relays},"confirmed":{confirmed}"#)
        });
        let item = format!(
            r#""kind":"{kind}","id":"{id}","amount":{amount},"fee":{fee},"height":{mined},"memo":{memo},"state":"{state}"{to}{by}"#
        );
        items.push((at, item));
    }
    // What came to a public address, but for what the wallet's own unshielding paid it and change in the open.
    let change = |tx: &Digest| view.moves.iter().any(|coin| coin.spent && coin.tx == *tx);
    for coin in view.moves.iter().filter(|coin| !coin.spent && !change(&coin.tx)) {
        let Some(t_addr) = view.payable(coin.address) else { continue };
        let listed = crate::listed(&t_addr);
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

/// Where nodes on the internet see this computer, with `port`, and whether a connection each made to it there was taken:
/// asked of two of `nodes`, never one on this computer or its network, which sees it from inside. Open only if both say
/// so of one place, so no one node decides it. `None` unless two answer.
fn reached(nodes: &str, port: u16) -> Option<Zeroizing<String>> {
    let mut asked = HashSet::new();
    let answers: Vec<_> = nodes
        .split(',')
        .map(str::trim)
        .filter(|at| at.split('=').next().and_then(|at| at.parse().ok()).is_some_and(outside))
        .filter(|at| asked.insert(at.split('=').next()))
        .filter_map(|at| connect(at).ok()?.reach(port).ok())
        .take(2)
        .collect();
    let [(place, first), second] = answers[..] else { return None };
    let open = first && second == (place, true);
    Some(Zeroizing::new(format!(r#"{{"place":"{place}","open":{open}}}"#)))
}

/// Whether the node at `at` is out on the internet: not this computer, nor an address of a home or local network.
fn outside(at: std::net::SocketAddr) -> bool {
    let ip = at.ip();
    !ip.is_loopback()
        && !ip.is_unspecified()
        && match ip {
            std::net::IpAddr::V4(ip) => !ip.is_private() && !ip.is_link_local(),
            std::net::IpAddr::V6(ip) => !ip.is_unique_local() && !ip.is_unicast_link_local(),
        }
}

/// The wallet's own bonds, live ones, as the chain read so far has them: what a wallet read back from its words
/// finds without being told a relay's name.
fn mine(view: &Ledger) -> Zeroizing<String> {
    let bonds: Vec<_> = view
        .bonds()
        .filter(|(_, bond)| bond.live())
        .map(|(_, bond)| {
            let name = crate::release::hex(&bond.name);
            format!(r#"{{"name":"{name}","bond":{},"until":{},"leaving":{}}}"#, bond.value, bond.end, bond.leaving)
        })
        .collect();
    Zeroizing::new(format!(r#"{{"bonds":[{}]}}"#, bonds.join(",")))
}

/// The relay `name` as the chain read so far has it: the period's bond, its own with its term's end, its count of checks
/// this period, and the block its pay comes at.
fn relayed(view: &Ledger, name: &[u8; 32]) -> Zeroizing<String> {
    let relays = &view.relays;
    let bond = relays.bonds.iter().find(|(_, bond)| bond.live() && bond.name == *name);
    let own = bond.is_some_and(|(at, _)| view.bonds().any(|(entry, _)| entry == at));
    let until = bond.map_or("null".into(), |(_, bond)| bond.end.to_string());
    let count = relays.checks.tally(name);
    let paid_at = (view.end.height / money::WEEK + 1) * money::WEEK;
    Zeroizing::new(format!(
        concat!(
            r#"{{"in_force":{},"registered":{},"bond":{},"until":{},"leaving":{},"own":{},"#,
            r#""checks":{{"passed":{},"judged":{},"drawn":{},"made":{},"owed":{}}},"pay_at":{}}}"#
        ),
        relays.bond,
        bond.is_some(),
        bond.map_or(0, |(_, bond)| bond.value),
        until,
        bond.is_some_and(|(_, bond)| bond.leaving),
        own,
        count.passed,
        count.judged,
        count.drawn,
        count.made,
        count.owed,
        paid_at
    ))
}

/// An address as the app shows it: whole, and short.
pub fn shown(text: &str) -> String {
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

/// The view a wallet made by this program opens with before its chain is read: the release's state, in which it
/// holds nothing, since it was paid nothing before it was made; the answer is marked as still reading until the
/// chain is read, which also covers a wallet restored with a birthday. A wallet with no birthday has none: its
/// balance is not known until the chain is read.
fn born(reader: &Reader, store: &Path) -> Option<Ledger> {
    let mut view = Ledger::born(reader.viewer.clone(), Some(wallet::birthday(store)?));
    let (t, bonds) = reader.t_addrs.split_at_checked(ADDRESSES as usize)?;
    (view.t_addrs, view.bond_addrs) = (t.to_vec(), bonds.to_vec());
    Some(view)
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

/// The fee a `send` or `move` would pay, its coins chosen as the payment chooses them: of every transaction it goes in.
fn fee(view: &Ledger, request: &Json) -> Answer {
    let amount = request.get("amount").number().ok_or_else(|| wrong("amount", "a whole number of units"))?;
    let scale = view.scale();
    // A payment spends the two newest pools' notes, so its fee is reckoned on them.
    let chosen = |pays| wallet::parts(view.free(), pays, amount, 0, scale).and_then(|parts| fees(&parts));
    let open = |coins, outputs| tx::open_bytes(coins, 1, outputs, view.end.height);
    let fee = match (request.get("for").text(), request.get("direction").text()) {
        (Some("send"), _) if request.get("from").text() == Some("public") => {
            let chosen = wallet::public_parts(&view.public, amount, view.end.height, scale);
            chosen.map_or_else(|| Some((wallet::fee_at(0, 0, open(1, 2), scale)?, 1)), |parts| fees(&parts))
        }
        (Some("send"), _) => chosen(usize::from(!request.get("to").text().is_some_and(public))),
        (Some("move"), Some("unshield")) => chosen(0),
        (Some("move"), Some("shield")) => {
            let loose: Vec<_> = view.loose().cloned().collect();
            let parts = wallet::fullest(&loose, scale)
                .and_then(|first| wallet::shieldings(&loose, first, Some(amount), view.end.height, scale));
            // With no coins to shield, the fee one coin's shielding would pay.
            parts.map_or_else(|| Some((wallet::shield_fee(amount, open(1, 1), scale)?, 1)), |parts| fees(&parts))
        }
        _ => return Err(wrong("call", "for is send or move, and a move's direction shield or unshield")),
    };
    let (fee, payments) = fee.ok_or_else(|| refused(&waiting(view)))?;
    Ok(Zeroizing::new(format!(r#"{{"fee":{fee},"payments":{payments}}}"#)))
}

/// The answer to a payment, `went` whether it left: a payment too large for one transaction goes in several, `txids`
/// the ID of each, `txid` the first's. One stopped part way answers those sent, which stand, with `left`, the units
/// not paid, and `why`: the rest is what to pay again, not the whole.
fn answered(sent: io::Result<Vec<Digest>>, went: bool) -> Answer {
    let (ids, partly) = match sent {
        Ok(ids) => (ids, String::new()),
        Err(e) => match e.get_ref().and_then(|inner| inner.downcast_ref::<crate::Partly>()) {
            Some(partly) => (partly.ids.clone(), format!(r#","left":{},"why":{}"#, partly.left, quote(&partly.why))),
            None => return Err(ended(&e, went)),
        },
    };
    let ids: Vec<String> = ids.iter().map(|id| quote(&rpc::hex(id))).collect();
    let first = ids.first().ok_or_else(|| wrong("amount", "nothing to pay"))?;
    Ok(Zeroizing::new(format!(r#"{{"txid":{first},"txids":[{}]{partly}}}"#, ids.join(","))))
}

/// The fees of the transactions a payment goes in, together, and how many they are.
fn fees<T, U>(parts: &[(T, u64, U)]) -> Option<(u64, usize)> {
    Some((parts.iter().try_fold(0u64, |sum, (_, fee, _)| sum.checked_add(*fee))?, parts.len()))
}

/// The wallet command a `send`, `move`, `relay-bond` or `relay-end` is, and what follows it as the command's own words
/// would.
fn order(view: &Ledger, call: &str, request: &Json) -> Result<(&'static str, Vec<String>), Wrong> {
    let relay = || {
        let name = request.get("name").text().and_then(crate::release::name);
        name.map(|name| crate::release::hex(&name)).ok_or_else(|| wrong("name", "a relay's name is 64 hex digits"))
    };
    if call == "relay-end" {
        return Ok(("relay-end", vec![relay()?]));
    }
    let amount = request.get("amount").number().filter(|amount| *amount > 0);
    let coins = wallet::coins(amount.ok_or_else(|| wrong("amount", "a whole number of units above 0"))?);
    match (call, request.get("direction").text()) {
        ("relay-bond", _) => {
            let word = request.get("word").text().map(str::trim).filter(|word| crate::claim(word).is_some());
            let word = word.ok_or_else(|| wrong("word", "not what node --word prints"))?;
            Ok(("relay-bond", vec![word.into(), coins]))
        }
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
            let loose: Vec<_> = view.loose().cloned().collect();
            let from = wallet::fullest(&loose, view.scale());
            Ok(("shield", vec![from.ok_or_else(|| refused(&short(view)))?.to_string(), coins]))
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

/// The request whose payment is being made.
static ASKED: AtomicU64 = AtomicU64::new(0);

/// Tells the app what the payment asked for waits for now.
pub(crate) fn step(event: &str) {
    if SERVING.get().is_some() {
        tell(&format!(r#"{{"id":{},"event":"{event}"}}"#, ASKED.load(Ordering::Relaxed)));
    }
}

/// The error a refused payment is.
fn refused(e: &io::Error) -> Wrong {
    let why = e.to_string();
    let code = match () {
        () if why.starts_with("too little until older notes move") => "moving",
        () if why.starts_with("too little") => "funds",
        () if why.starts_with("a bond is") => "amount",
        () if why.starts_with("relays") => "relays",
        () if e.kind() == ErrorKind::InvalidInput => "address",
        () => "node",
    };
    (code, why)
}

/// The error a reading for a payment ended with: `relays` when no path of relays stood to read by, else `node`.
fn unreached(e: &io::Error) -> Wrong {
    match refused(e) {
        ("relays", why) => ("relays", why),
        (_, why) => ("node", why),
    }
}

/// The error a payment ended with, `went` saying whether it may have left this machine all the same.
fn ended(e: &io::Error, went: bool) -> Wrong {
    match refused(e) {
        ("node" | "address", why) if went => ("waits", why),
        refused => refused,
    }
}

/// The folders `aside` made beside `store`, oldest first, with their times.
fn asides(store: &Path) -> Answer {
    let folder = store.parent().filter(|folder| !folder.as_os_str().is_empty()).unwrap_or(Path::new("."));
    let mut times: Vec<u64> = std::fs::read_dir(folder)
        .map_err(|e| failed(&e))?
        .filter_map(|entry| {
            let entry = entry.ok()?;
            entry.file_type().ok()?.is_dir().then(|| aside_time(entry.file_name().to_str()?))?
        })
        .collect();
    times.sort_unstable();
    let listed: Vec<_> = times.iter().map(|time| format!(r#"{{"name":"aside-{time}","time":{time}}}"#)).collect();
    Ok(Zeroizing::new(format!(r#"{{"asides":[{}]}}"#, listed.join(","))))
}

/// The time in the name of a folder `aside` made, `aside-` and the seconds written plainly: nothing else is one.
fn aside_time(name: &str) -> Option<u64> {
    let time = name.strip_prefix("aside-")?;
    time.parse().ok().filter(|parsed: &u64| parsed.to_string() == time)
}

/// A file's own name, without its folder.
fn named(file: &Path) -> &std::ffi::OsStr {
    file.file_name().unwrap_or_default()
}

/// Renames each file to its pair, in order: if one fails, those renamed go back and the error is the answer.
fn carried(moves: &[(PathBuf, PathBuf)]) -> Result<(), Wrong> {
    for (done, (from, to)) in moves.iter().enumerate() {
        if let Err(e) = std::fs::rename(from, to) {
            for (from, to) in moves[..done].iter().rev() {
                let _ = std::fs::rename(to, from);
            }
            return Err(failed(&e));
        }
    }
    Ok(())
}

/// An error of the operating system's, as an answer's.
pub fn failed(e: &io::Error) -> Wrong {
    ("node", e.to_string())
}

/// An error's code and why.
pub fn wrong(code: &'static str, why: &str) -> Wrong {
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
    use keys::Identity;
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
            writing: Mutex::new(()),
            last: Mutex::new(Instant::now()),
            relays: Mutex::new(None),
            told: Mutex::new(String::new()),
            words_on: Mutex::default(),
            link: Mutex::new(None),
            listening: std::sync::atomic::AtomicBool::new(false),
            reading: std::sync::atomic::AtomicBool::new(false),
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
        assert_eq!(asked(&service, r#"{"call":"relay-mine"}"#).unwrap(), r#"{"bonds":[]}"#);
        assert_eq!(asked(&service, r#"{"call":"reach","port":0}"#), Err("port"));
        assert!(reached("127.0.0.1:1, 172.16.5.2:1=ab", 18_445).is_none(), "none asked: each is inside");
        assert!(outside("203.0.113.7:1".parse().unwrap()) && outside("[2001:db8::1]:1".parse().unwrap()));
        let inside = ["127.0.0.1:1", "172.16.5.2:1", "10.0.0.1:1", "[::1]:1", "[fd00::1]:1", "[fe80::1]:1"];
        assert!(inside.iter().all(|at| !outside(at.parse().unwrap())));
        // A view saved off a step's block is never paid from before the chain is read: no node is even asked.
        let reader = Reader::new(&seed, &store);
        assert!(kept(&reader, &store, "127.0.0.1:1", None).unwrap().is_none(), "block 41 is no step's");
        let open = Ledger::decode(Viewer::new(&seed, ADDRESSES), &view.encode());
        assert!(kept(&reader, &store, "127.0.0.1:1", open).is_err(), "one just read is paid from at any block");
        view.end.height = wallet::STEP + 1;
        std::fs::write(&store, wallet::store(&reader.key, &view.encode(), [2; 12])).unwrap();
        assert!(
            kept(&reader, &store, "127.0.0.1:1", None).is_err(),
            "block 60 is: the node is asked, and is not there"
        );
        std::fs::remove_dir_all(&folder).unwrap();
    }

    #[test]
    fn a_payment_in_the_open_goes_from_a_fresh_following_once_with_what_the_store_says_was_sent() {
        let folder = std::env::temp_dir().join(format!("coin-serve-ready-{}", std::process::id()));
        std::fs::create_dir_all(&folder).unwrap();
        let store = folder.join("store");
        let reader = Arc::new(Reader::new(&[6; 32], &store));
        let mut view = Ledger::new(Viewer::new(&[6; 32], ADDRESSES));
        view.end.height = 42;
        let sent = Sent { key: [1; 64], at: 41, pool: None, ends: None, aged: None, id: None, spends: vec![[1; 64]] };
        // Another program paid from this store since the following.
        let mut stored = Ledger::decode(reader.viewer.clone(), &view.encode()).unwrap();
        stored.sent.push(sent);
        std::fs::write(&store, wallet::store(&reader.key, &stored.encode(), [1; 12])).unwrap();
        let linked = || {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let at = listener.local_addr().unwrap();
            let other = std::thread::spawn(move || {
                let mut stream = listener.accept().unwrap().0;
                link::accept(&mut stream, [3; 32]).unwrap();
            });
            let node = Node::connect(TcpStream::connect(at).unwrap(), [5; 64]).unwrap();
            other.join().unwrap();
            node
        };
        let service = service(&store);
        let open = |read, ended| Open {
            reader: Arc::clone(&reader),
            view: Ledger::decode(reader.viewer.clone(), &view.encode()),
            early: None,
            last: None,
            read,
            went: true,
            moved: false,
            ready: Some((ended, linked())),
        };
        let now = Instant::now();
        *held(&service.open) = Some(open(true, now));
        let (paid_from, _, saved) = service.ready(&reader).expect("a following that just ended");
        assert_eq!((paid_from.end.height, paid_from.sent.len()), (42, 1), "its view, and what was sent since");
        assert!(saved.is_some());
        assert!(service.ready(&reader).is_none(), "a link serves one payment");
        let stale = now.checked_sub(FRESH).unwrap();
        *held(&service.open) = Some(open(true, stale));
        assert!(service.ready(&reader).is_none(), "a following that ended too long ago is not paid from");
        *held(&service.open) = Some(open(false, now));
        assert!(service.ready(&reader).is_none(), "nor is the store's view before a following ends");
        std::fs::remove_dir_all(&folder).unwrap();
    }

    #[test]
    fn a_payment_sent_while_a_following_asks_the_node_stays_in_the_list_and_the_view() {
        let folder = std::env::temp_dir().join(format!("coin-serve-meanwhile-{}", std::process::id()));
        std::fs::create_dir_all(&folder).unwrap();
        let store = folder.join("store");
        let reader = Reader::new(&[7; 32], &store);
        let tx = tx::Tx {
            version: tx::VERSION,
            anchor: [0; 64],
            not_before: 42,
            reveal: [0; 32],
            pool: 0,
            moves: vec![],
            nullifiers: vec![],
            outputs: vec![],
            t_inputs: vec![tx::TInput {
                tx: [2; 64],
                index: 0,
                key: [0; keys::T_KEY],
                other: [0; keys::T_ADDR],
                signature: [0; keys::T_SIGNATURE],
                locked: None,
                fallback: None,
                multi: None,
            }],
            t_outputs: vec![],
            fee: 1_000,
            proof: vec![],
            bond: None,
            carried: vec![],
            calls: vec![],
        };
        // The following took its view, then a payment from a fresh view was kept in the store and the list.
        let mut view = Ledger::new(Viewer::new(&[7; 32], ADDRESSES));
        view.end.height = 42;
        let mut stored = Ledger::decode(reader.viewer.clone(), &view.encode()).unwrap();
        stored.sent.push(Sent { key: tx.id(), at: 42, pool: None, ends: None, aged: None, id: None, spends: vec![] });
        std::fs::write(&store, wallet::store(&reader.key, &stored.encode(), [1; 12])).unwrap();
        assert!(tx::Tx::decode(&tx.encode()).is_some(), "a payment as the list keeps it");
        crate::keep(&reader.key, &store, &[tx.encode()]).unwrap();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let at = listener.local_addr().unwrap();
        let other = std::thread::spawn(move || {
            let mut stream = listener.accept().unwrap().0;
            link::accept(&mut stream, [3; 32]).unwrap();
        });
        let mut node = Node::connect(TcpStream::connect(at).unwrap(), [5; 64]).unwrap();
        other.join().unwrap();
        service(&store).sent_again(&reader, &mut view, &mut node);
        assert!(view.sent.iter().any(|sent| sent.key == tx.id()), "the view the following puts up shows it");
        assert_eq!(crate::unmined(&reader.key, &store), [tx.encode()], "and the list to send again keeps it");
        std::fs::remove_dir_all(&folder).unwrap();
    }

    #[test]
    fn an_unlock_shows_where_the_wallet_last_read_until_it_reads_again() {
        let folder = std::env::temp_dir().join(format!("coin-serve-last-{}", std::process::id()));
        std::fs::create_dir_all(&folder).unwrap();
        let store = folder.join("store");
        let reader = Reader::new(&[4; 32], &store);
        let at = |height| {
            let mut view = Ledger::new(Viewer::new(&[4; 32], ADDRESSES));
            view.end.height = height;
            wallet::store(&reader.key, &view.encode(), [1; 12])
        };
        let service = service(&store);
        let shown = || service.shown(|view, _| Ok(view.end.height)).unwrap();
        std::fs::write(&store, at(60)).unwrap();
        std::fs::write(store.with_extension("last"), at(97)).unwrap();
        service.opened(&[4; 32]);
        assert_eq!(shown(), 97, "the last reading's figures, not the store's");
        assert!(service.viewed(|view, _| Ok(view.end.height == 60)).unwrap(), "a payment goes from the store's");
        held(&service.open).as_mut().unwrap().read = true;
        assert_eq!(shown(), 60, "once read, the view the reading left");
        // One older than the store, as after the command-line wallet read on, is not shown.
        std::fs::write(store.with_extension("last"), at(40)).unwrap();
        service.opened(&[4; 32]);
        assert_eq!(shown(), 60);
        std::fs::remove_dir_all(&folder).unwrap();
    }

    #[test]
    fn a_move_refused_before_it_left_is_not_the_unlocks_move_and_one_that_may_have_left_is() {
        let folder = std::env::temp_dir().join(format!("coin-serve-went-{}", std::process::id()));
        std::fs::create_dir_all(&folder).unwrap();
        let store = folder.join("store");
        let reader = Arc::new(Reader::new(&[4; 32], &store));
        let mut view = Ledger::new(Viewer::new(&[4; 32], ADDRESSES));
        view.end.height = 42;
        let sent = |key, at| Sent {
            key: [key; 64],
            at,
            pool: Some(0),
            ends: None,
            aged: None,
            id: None,
            spends: vec![[key; 64]],
        };
        view.sent = vec![sent(1, 40)];
        let keep = |view: &Ledger| {
            std::fs::write(&store, wallet::store(&reader.key, &view.encode(), [1; 12])).unwrap();
        };
        keep(&view);
        let service = service(&store);
        let shown = Ledger::decode(reader.viewer.clone(), &view.encode());
        *held(&service.open) = Some(Open {
            reader: Arc::clone(&reader),
            view: shown,
            early: None,
            last: None,
            read: false,
            went: true,
            moved: false,
            ready: None,
        });
        assert!(service.unread(), "the first payment goes from the store");
        // The reading it waited for ended: it goes from the view that one left.
        held(&service.open).as_mut().unwrap().read = true;
        assert!(!service.unread());
        // The store is read from a little behind the chain, so it can still list what the view has seen end.
        let before = vec![];
        // Three relays were not to be had: the store is as it was, and a second try is the unlock's first move.
        assert!(!service.went(&reader, &before, 42) && !service.went(&reader, &before, 42));
        // The first relay took it and did not answer: the store keeps it as sent, and the view shows it.
        view.sent.push(sent(2, 42));
        keep(&view);
        assert!(service.went(&reader, &before, 42));
        assert!(!service.went(&reader, &view.sent, 42), "nor is one sent at the same height before");
        assert_eq!(held(&service.open).as_ref().unwrap().view.as_ref().unwrap().sent, view.sent);
        std::fs::remove_file(&store).unwrap();
        assert!(service.went(&reader, &before, 42), "no store to tell by");
        // One that may have left is told apart from one refused: made again, it would pay twice.
        let code = |why: &str, went| ended(&io::Error::other(why), went).0;
        assert_eq!((code(wallet::REFUSED, true), code("no answer", false)), ("waits", "node"));
        let invalid = ended(&ErrorKind::InvalidInput.into(), true).0;
        assert_eq!(invalid, "waits", "an error of the link's, not of the address, which is read before");
        assert_eq!((code(wallet::UNWRAPPED, true), code("too little", true)), ("relays", "funds"));
        assert_eq!(code(wallet::UNTAKEN, true), "relays", "no first relay took it: nothing left");
        assert_eq!(code(wallet::TOO_LARGE, true), "relays", "no packet holds it: nothing left");
        let unread = |why: &str| unreached(&io::Error::other(why)).0;
        assert_eq!((unread(crate::NO_PATH), unread("too little"), unread("no answer")), ("relays", "node", "node"));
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
    fn a_site_is_signed_in_to_by_an_address_of_its_own_and_by_the_same_again() {
        let folder = std::env::temp_dir().join(format!("coin-serve-login-{}", std::process::id()));
        std::fs::create_dir_all(&folder).unwrap();
        let store = folder.join("store");
        let (service, now, address) = (service(&store), wallet::clock(), [0; keys::T_ADDR]);
        let link = |site: &str, expires| {
            let (site, text) = (site.into(), "Sign in to Example".into());
            login::Request { site, address, nonce: [9; 32], issued: now - 9, expires, asks: login::Asks::SignIn(text) }
                .link("/nlz/login")
        };
        let (site, there) = ("https://play.example", link("https://play.example", now + 300));
        let asks = |link: &str| asked(&service, &format!(r#"{{"call":"login-ask","link":"{link}"}}"#));
        let signs = |link: &str, passphrase: &str, more: &str| {
            let call = format!(r#"{{"call":"login","link":"{link}","passphrase":"{passphrase}"{more}}}"#);
            asked(&service, &call).map(|answer| rpc::parse(&answer).unwrap())
        };
        let words = wallet::words(&[7; 32]);
        asked(&service, &format!(r#"{{"call":"restore","words":"{}","passphrase":"one"}}"#, *words)).unwrap();

        let new = format!(
            r#"{{"site":"{site}","text":"Sign in to Example","ends":{},"address":null,"index":null,"last":null}}"#,
            now + 300
        );
        assert_eq!(asks(&there).as_ref(), Ok(&new));
        assert_eq!(asks(&link(site, now - 1)), Err("ended"));
        assert_eq!(asks("nlz:tnlz1q?amount=1"), Err("link"));
        assert_eq!(signs(&there, "two", ""), Err("passphrase"));
        assert_eq!(signs(&there, "one", r#","address":4"#), Err("address"));
        assert_eq!(asked(&service, r#"{"call":"logins"}"#).as_deref(), Ok(r#"{"logins":[]}"#), "nothing signed yet");

        let index = |signed: &Json| u32::try_from(signed.get("index").number().unwrap()).unwrap();
        let whole = |signed: &Json| signed.get("address").get("whole").text().unwrap().to_owned();
        let signed = signs(&there, "one", "").unwrap();
        assert_eq!(signed.get("to").text(), Some("https://play.example/nlz/login"));
        let answer = login::Answer::parse(signed.get("answer").text().unwrap()).unwrap();
        assert!(answer.answers(site, &there, wallet::clock()), "what the site checks");
        assert_eq!(signed.get("marks").text(), Some(&*answer.request.marks()), "and what it shows");
        assert_eq!(wallet::t_text(&answer.request.address), whole(&signed));
        assert_eq!(answer.request.address, keys::t_address(&keys::transparent(&[7; 32], index(&signed))));
        assert!(wallet::SITES.contains(&index(&signed)));
        assert!(asks(&there).unwrap().contains(&whole(&signed)), "shown the next time");

        // Looked for at once; and the store is read again for it, since these words may have been paid there before.
        let reader = Arc::clone(&held(&service.open).as_ref().unwrap().reader);
        assert_eq!(*held(&reader.sites), [(index(&signed), answer.request.address)]);
        assert!(reader.watch(&store));
        site::read(&reader.key, &store).unwrap();
        assert_eq!(index(&signs(&there, "one", "").unwrap()), index(&signed), "the same address again");
        assert!(!reader.watch(&store), "read once");

        // So it is in a wallet made here, whose words another device may have signed in with first.
        std::fs::write(wallet::birthday_file(&store), "300").unwrap();
        let other = signs(&link("https://other.example", now + 300), "one", "").unwrap();
        assert_ne!(whole(&other), whole(&signed), "another site's is another");
        assert!(reader.watch(&store));
        assert_eq!(index(&signs(&there, "one", r#","address":0"#).unwrap()), 0, "one of the wallet's own, if asked");
        assert_eq!(index(&signs(&there, "one", "").unwrap()), 0, "then that one, the last used there");
        let listed = rpc::parse(&asked(&service, r#"{"call":"logins"}"#).unwrap()).unwrap();
        let Json::List(listed) = listed.get("logins") else { panic!("a list") };
        let sites: Vec<_> = listed.iter().map(|one| (one.get("site").text().unwrap(), index(one))).collect();
        assert_eq!(sites, [(site, 0), ("https://other.example", index(&other)), (site, index(&signed))]);

        asked(&service, r#"{"call":"lock"}"#).unwrap();
        assert_eq!(asks(&there), Ok(new), "locked, it does not say where it signed in");
        assert_eq!(asked(&service, r#"{"call":"logins"}"#), Err("locked"));
        assert_eq!(index(&signs(&there, "one", "").unwrap()), 0, "a link that opens a locked wallet is answered");
        assert_eq!(asked(&service, r#"{"call":"balance"}"#), Err("locked"), "which stays locked");
        std::fs::remove_dir_all(&folder).unwrap();
    }

    #[test]
    fn an_action_is_told_in_the_wallets_words_and_signed_by_the_address_it_names() {
        let folder = std::env::temp_dir().join(format!("coin-serve-action-{}", std::process::id()));
        std::fs::create_dir_all(&folder).unwrap();
        let store = folder.join("store");
        let (service, now, site) = (service(&store), wallet::clock(), "https://play.example");
        let words = wallet::words(&[7; 32]);
        asked(&service, &format!(r#"{{"call":"restore","words":"{}","passphrase":"one"}}"#, *words)).unwrap();
        let own = |seed, index| keys::t_address(&keys::transparent(&[seed; 32], index));
        let other = own(8, 0);
        let boat = login::Action {
            action: login::Kind::Use,
            word: Some("mend".into()),
            what: Some("boat".into()),
            object: 412,
            with: 97,
            part: Some("sail".into()),
            token: None,
            count: 1,
            offer: 0,
            to: None,
            price: 0,
            nlz: 0,
            fee: 0,
            deposit: 0,
            pays: vec![],
            uses: vec![(20, "old rope".into()), (3, "tar".into())],
        };
        let bare = login::Action { word: None, with: 0, part: None, uses: vec![], ..boat.clone() };
        let link = |address, action: &login::Action, expires| {
            let asks = login::Asks::Approve(Box::new(action.clone()));
            login::Request { site: site.into(), address, nonce: [9; 32], issued: expires - 120, expires, asks }
                .link("/a")
        };
        let asks = |link: &str| asked(&service, &format!(r#"{{"call":"action-ask","link":"{link}"}}"#));
        let signs = |link: &str, passphrase: &str| {
            let call = format!(r#"{{"call":"action","link":"{link}","passphrase":"{passphrase}"}}"#);
            asked(&service, &call).map(|answer| rpc::parse(&answer).unwrap())
        };
        // As late as a wallet takes one, by a site's clock a minute fast: making keys is slow in a test.
        let ends = now + 180;
        let to = wallet::t_text(&other);
        let sale = login::Action { action: login::Kind::Offer, price: 50_000_000, ..bare.clone() };
        let said = [
            (
                boat.clone(),
                "\"Mend: boat 412 with boat 97, sail.\",\"Costs 20 old rope and 3 tar, kept by the site.\"".into(),
            ),
            (sale.clone(), "\"Offer boat 412 at 0.5 NLZ, to anyone.\"".into()),
            (
                login::Action { count: 3, to: Some(other), ..sale.clone() },
                format!("\"Offer 3 of boat 412 at 0.5 NLZ each, 1.5 NLZ for all, to {to} alone.\""),
            ),
            (
                login::Action { action: login::Kind::Cancel, count: 0, offer: 88, ..bare.clone() },
                "\"Cancel offer 88 of boat 412.\"".into(),
            ),
            (
                login::Action { action: login::Kind::Give, count: 2, to: Some(other), ..bare.clone() },
                format!("\"Give 2 of boat 412 to {to}.\""),
            ),
            (
                login::Action { action: login::Kind::Destroy, ..bare.clone() },
                "\"Destroy boat 412. It is gone for good.\"".into(),
            ),
        ];
        for (action, says) in said {
            let answer = asks(&link(own(7, 2), &action, ends)).unwrap();
            assert!(answer.ends_with(&format!(r#""says":[{says}]}}"#)), "{answer}");
            assert!(answer.starts_with(&format!(r#"{{"site":"{site}","ends":{ends},"address":{{"whole":""#)));
        }

        let link_of = |address| link(address, &boat, ends);
        assert_eq!(signs(&link_of(own(7, 2)), "two"), Err("passphrase"));
        assert_eq!(signs(&link_of(other), "one"), Err("address"), "another wallet's account");
        let signed = signs(&link_of(own(7, 2)), "one").unwrap();
        assert_eq!(signed.get("to").text(), Some("https://play.example/a"));
        let answer = login::Answer::parse(signed.get("answer").text().unwrap()).unwrap();
        assert!(answer.answers(site, &link_of(own(7, 2)), now), "what the site checks");

        // The account it signed in with, made for the site: found from the words alone.
        let (asks_mend, _) = login::Request::asked(&link_of(other), &other).unwrap();
        let sign_in = login::Asks::SignIn("Sign in to Example".into());
        let sign_in = login::Request { expires: now + 300, asks: sign_in, ..asks_mend }.link("/nlz/login");
        let login = asked(&service, &format!(r#"{{"call":"login","link":"{sign_in}","passphrase":"one"}}"#)).unwrap();
        let login = rpc::parse(&login).unwrap();
        let account = wallet::t_parse(login.get("address").get("whole").text().unwrap()).unwrap();
        asked(&service, r#"{"call":"lock"}"#).unwrap();
        std::fs::remove_file(store.with_extension("logins")).unwrap();
        assert!(signs(&link_of(account), "one").is_ok(), "locked, and with its list lost");

        let now = wallet::clock();
        let paid = login::Action { nlz: 1, fee: 1, ..boat.clone() };
        assert_eq!(asks(&link(own(7, 2), &paid, ends)), Err("transaction"));
        assert_eq!(signs(&link(own(7, 2), &paid, ends), "one"), Err("transaction"));
        assert!(asks(&link(own(7, 2), &boat, now - 60)).is_ok(), "a clock a minute fast");
        assert_eq!(asks(&link(own(7, 2), &boat, now - 130)), Err("ended"));
        assert_eq!(asks(&sign_in), Err("link"), "no sign-in is an action");
        let call = format!(r#"{{"call":"login-ask","link":"{}"}}"#, link_of(own(7, 2)));
        assert_eq!(asked(&service, &call), Err("link"), "nor the other way");
        std::fs::remove_dir_all(&folder).unwrap();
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
    fn a_wallet_set_aside_leaves_room_for_another_and_comes_back_whole() {
        let folder = std::env::temp_dir().join(format!("coin-serve-aside-{}", std::process::id()));
        std::fs::create_dir_all(&folder).unwrap();
        let store = folder.join("store");
        let service = service(&store);
        let name =
            |answer: Result<String, _>| rpc::parse(&answer.unwrap()).unwrap().get("name").text().unwrap().to_owned();
        assert_eq!(asked(&service, r#"{"call":"aside"}"#), Err("words"), "nothing to set aside");
        asked(&service, r#"{"call":"new","passphrase":"one"}"#).unwrap();
        asked(&service, r#"{"call":"new-address"}"#).unwrap();
        std::fs::write(&store, "the view").unwrap();
        let one = name(asked(&service, r#"{"call":"aside"}"#));
        assert!(service.files().iter().all(|file| !file.exists()), "every file moved");
        assert_eq!(asked(&service, r#"{"call":"balance"}"#), Err("locked"));
        assert_eq!(asked(&service, r#"{"call":"unlock","passphrase":"one"}"#), Err("words"));
        let back = |name: &str| asked(&service, &format!(r#"{{"call":"back","name":"{name}"}}"#));
        assert_eq!(back("aside-5"), Err("name"), "no wallet in a folder not there");
        asked(&service, r#"{"call":"new","passphrase":"two"}"#).unwrap();
        assert_eq!(back(&one), Err("exists"), "never over another wallet");
        let two = name(asked(&service, r#"{"call":"aside"}"#));
        assert_ne!(one, two);
        let listed = asked(&service, r#"{"call":"asides"}"#).unwrap();
        assert!(listed.contains(&format!(r#""name":"{one}""#)) && listed.contains(&format!(r#""name":"{two}""#)));
        assert_eq!(back("../aside-1"), Err("name"));
        assert_eq!(back("aside-01"), Err("name"));
        back(&one).unwrap();
        assert!(!folder.join(&one).exists(), "the emptied folder is gone");
        assert_eq!(asked(&service, r#"{"call":"balance"}"#), Err("locked"), "back, it stays locked");
        assert_eq!(
            asked(&service, r#"{"call":"unlock","passphrase":"one"}"#).as_deref(),
            Ok(r#"{"addresses":4,"given":1}"#)
        );
        assert_eq!(std::fs::read(&store).unwrap(), b"the view");
        assert_eq!(back(&two), Err("exists"));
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
        // A wallet made here was paid nothing before: it answers at once, with nothing, marked as still reading.
        let first = asked(&service, r#"{"call":"balance"}"#).unwrap();
        assert!(first.starts_with(r#"{"private":0,"#) && first.ends_with(r#""reading":true}"#), "{}", &*first);
        // What needs the chain as it is now is refused as before: a relay's state, a fee, a payment's order.
        let relay = format!(r#"{{"call":"relay-state","name":"{}"}}"#, "ab".repeat(32));
        assert_eq!(asked(&service, &relay), Err("node"));
        assert_eq!(asked(&service, r#"{"call":"fee","to":"x","amount":1}"#), Err("node"));
        let shield = r#"{"call":"move","passphrase":"one","direction":"shield","amount":5}"#;
        assert_eq!(asked(&service, shield), Err("node"));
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
    #[cfg(feature = "test-network")]
    fn an_app_that_asks_for_moves_until_the_count_stays_is_told_what_is_left() {
        let (seed, owner) = ([5; 32], keys::address(&[5; 32], 0).owner);
        let reader = Reader::new(&seed, &std::env::temp_dir().join(format!("coin-serve-moves-{}", std::process::id())));
        // Three notes of pool 0, the wallet opened once it is sealed: none can be spent, and all are due.
        let aged = || {
            let mut view = Ledger::new(Viewer::new(&seed, ADDRESSES));
            view.end.height = money::OPENINGS[0].1;
            let note = |n: u8| wallet::Owned {
                pool: 0,
                position: n.into(),
                height: 1,
                address: 0,
                owner,
                note: note::Note { value: 1_000_000, rho: [n; 64], memo: [0; note::MEMO], lock: None },
                r: Zeroizing::new([0; 64]),
                nullifier: [n; 64],
                returned: false,
            };
            view.notes = (1..=3).map(|n| (note(n), [[0; 64]; tree::DEPTH])).collect();
            view
        };
        let told = |view: &Ledger, moved| {
            let told = rpc::parse(&balance(view, &reader, false, moved, &[])).unwrap();
            ["moves", "unlocks", "ready_in"].map(|key| told.get(key).number().unwrap_or(0)) // 0: `null`
        };
        // The app asks for a move until `moves` does not fall. `fresh`: the view is the one the move left; `most`: the
        // moves one unlock makes.
        let asks = |fresh: bool, most: usize| {
            let (mut view, mut store) = (aged(), aged());
            let mut before = told(&view, false)[0];
            for _ in 0..8 {
                if store.sent.len() < most
                    && let Some(key) = store.due().first().map(|(coin, _)| coin.nullifier)
                {
                    let (at, pool) = (store.end.height, Some(0));
                    store.sent.push(Sent { key, at, pool, ends: None, aged: None, id: None, spends: vec![key] });
                }
                if fresh {
                    view.sent_since(&store);
                }
                let after = told(&view, true)[0];
                if after >= before {
                    break;
                }
                before = after;
            }
            (store.sent.len(), told(&view, true))
        };
        assert_eq!(told(&aged(), false), [3, 2, 0], "this unlock's move and two unlocks more");
        assert_eq!(asks(false, 8), (1, [3, 3, 0]), "a count that stays after a move stops the app after one");
        assert_eq!(asks(true, 8), (3, [0, 0, 2 * chain::TARGET]), "a run of moves, which one an unlock stops");
        assert_eq!(asks(true, 1), (1, [2, 2, 0]), "one move, and what is left is told");
    }

    /// Two public coins, of 10,000 and 6,000, and a payment of 100 and a fee of 7 on its way that spends the first.
    fn the_public_part_with_a_coin_in_a_waiting_payment(view: &mut Ledger, reader: &Reader) {
        let (paid, sent) = (std::mem::take(&mut view.paid), std::mem::take(&mut view.sent));
        let coin = |tx, value| wallet::Public { tx: [tx; 64], index: 0, address: 0, value };
        view.public = vec![coin(1, 10_000), coin(2, 6_000)];
        let shown = |view: &Ledger| {
            let balance = rpc::parse(&balance(view, reader, false, false, &[])).unwrap();
            ["public", "public_ready"].map(|key| balance.get(key).number())
        };
        let shield = |view: &Ledger| {
            let order = order(view, "move", &rpc::parse(r#"{"direction":"shield","amount":5}"#).unwrap());
            order.map_err(|(code, why)| (code, why.starts_with("too little until your last public payment")))
        };
        assert_eq!(shown(view), [Some(16_000), Some(16_000)]);
        let spends = |key, view: &Ledger, coin: usize| {
            let mark = view.public[coin].mark();
            Sent {
                key: [key; 64],
                at: view.end.height,
                pool: None,
                ends: None,
                aged: None,
                id: None,
                spends: vec![mark],
            }
        };
        view.sent = vec![spends(9, view, 0)];
        let of = (100, 7, view.end.height);
        view.paid = vec![Paid { open: true, ..Paid::sent([9; 64], [0; 64], of, [0; note::MEMO]) }];
        assert_eq!(shown(view), [Some(15_893), Some(6_000)], "its change is the wallet's, and not ready");
        assert!(shield(view).is_ok());
        view.sent.push(spends(8, view, 1));
        assert_eq!(shield(view).unwrap_err(), ("funds", true), "refused, and why, in place of a payment never mined");
        (view.public, view.paid, view.sent) = (vec![], paid, sent);
    }

    #[test]
    fn a_public_payment_shows_the_relays_that_signed_it_until_a_block_holds_it_and_its_place_once_received() {
        let mut view = Ledger::new(Viewer::new(&[5; 32], ADDRESSES));
        view.end.height = 100;
        let (nullifier, owner) = ([6; 64], crate::listed(&[9; keys::T_ADDR]));
        view.paid = vec![Paid { open: true, ..Paid::sent(nullifier, owner, (90, 7, 99), [0; note::MEMO]) }];
        let by = [Arriving { tx: nullifier, amount: 90, sent: true, signed: 3, relays: 4, confirmed: true }];
        let says = |view: &Ledger, by: &[Arriving]| {
            activity(view, None, (0, 10), by).contains(r#""signed":3,"relays":4,"confirmed":true"#)
        };
        assert!(says(&view, &by) && !says(&view, &[]));
        assert!(!says(&view, &[Arriving { sent: false, ..by[0] }]));
        view.paid[0].mined = Some(100);
        assert!(!says(&view, &by), "a block holds it");
        view.t_addrs = vec![[8; keys::T_ADDR]];
        view.moves = vec![wallet::Move { tx: [3; 64], index: 1, address: 0, value: 5, height: 60, spent: false }];
        view.received = vec![Received { position: 7, height: 50, value: 6, mined: false, memo: [0; note::MEMO] }];
        let history = activity(&view, None, (0, 10), &[]);
        assert!(history.contains(&format!(r#""id":"{}:1""#, "03".repeat(64))) && history.contains(r#""id":"7""#));
        assert!(listed(&by).contains(r#""amount":90,"sent":true,"signed":3,"relays":4,"confirmed":true}"#));
    }

    #[test]
    fn notes_a_waiting_payment_spends_are_not_ready() {
        let seed = [5; 32];
        let reader = Reader::new(&seed, &std::env::temp_dir().join(format!("coin-serve-ready-{}", std::process::id())));
        let mut view = Ledger::new(Viewer::new(&seed, ADDRESSES));
        view.end.height = 100;
        let own = keys::address(&seed, 0).owner;
        // Two notes, a payment of 1,000 and a fee of 7 on its way spending the first: only the second is ready.
        let note = |n: u8, value| wallet::Owned {
            pool: 0,
            position: n.into(),
            height: 1,
            address: 0,
            owner: own,
            note: note::Note { value, rho: [n; 64], memo: [0; note::MEMO], lock: None },
            r: Zeroizing::new([0; 64]),
            nullifier: [n; 64],
            returned: false,
        };
        view.notes = vec![(note(61, 4_100), [[0; 64]; tree::DEPTH]), (note(9, 2_500), [[0; 64]; tree::DEPTH])];
        view.sent = vec![Sent {
            key: [61; 64],
            at: 61,
            pool: Some(0),
            ends: None,
            aged: None,
            id: None,
            spends: vec![[61; 64]],
        }];
        view.paid = vec![Paid::sent([61; 64], [3; 64], (1_000, 7, 61), [0; note::MEMO])];
        let ready = rpc::parse(&balance(&view, &reader, false, false, &[])).unwrap();
        assert_eq!(["private", "private_ready"].map(|key| ready.get(key).number()), [Some(5_593), Some(2_500)]);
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
            paid(own, 3_000, 60, None),
            paid([4; 64], 4_000, 61, None),
            // To the wallet's own address 0 from its notes: a move, not a shielding.
            Paid { public: false, ..paid(own, 500, 25, Some(30)) },
        ];
        // Sent long ago, and waiting all the same for as long as it can be mined; the one of block 10 is past that.
        let sent = |at: u8| Sent {
            key: [at; 64],
            at: at.into(),
            pool: Some(0),
            ends: None,
            aged: None,
            id: None,
            spends: vec![[at; 64]],
        };
        view.sent = vec![sent(60), sent(61)];
        let got =
            |position, height, value| wallet::Received { position, height, value, mined: false, memo: [0; note::MEMO] };
        // A note received and spent since, and the note the move made, which its line stands for.
        view.received = vec![got(7, 20, 600), got(8, 30, 500)];
        let raw = balance(&view, &reader, false, false, &[]);
        assert!(raw.contains(r#""waiting":0,"ripens_at":null"#), "no reward ripens: {}", raw.as_str());
        assert!(raw.contains(r#""ready_in":null"#), "nothing moves: {}", raw.as_str());
        let balance = rpc::parse(&raw).unwrap();
        assert_eq!(balance.get("pending_out").number(), Some(4_007), "what is out, the shielding and the dropped not");
        assert_eq!((balance.get("private").number(), balance.get("height").number()), (Some(0), Some(100)));
        assert_eq!((balance.get("moving").number(), balance.get("moves").number()), (Some(0), Some(0)));
        the_public_part_with_a_coin_in_a_waiting_payment(&mut view, &reader);
        let listed = rpc::parse(&activity(&view, Some(own), (0, 10), &[])).unwrap();
        let items = |key: &str| {
            (0..6)
                .map(|at| listed.get("items").param(at).get(key).text().unwrap_or_default().to_owned())
                .collect::<Vec<_>>()
        };
        let kinds = items("kind");
        let newest = ["sent", "shielded", "unshielded", "moved", "received", "sent"];
        assert_eq!(kinds, newest, "the waiting first, then the newest");
        assert!(listed.get("items").param(6).get("kind").text().is_none(), "the moved note is not received");
        let states = items("state");
        assert_eq!(states, ["waiting", "waiting", "mined", "mined", "mined", "dropped"]);
        assert_eq!(listed.get("items").param(2).get("to").text(), Some(wallet::t_text(&[9; keys::T_ADDR]).as_str()));
        let page = rpc::parse(&activity(&view, Some(own), (5, 10), &[])).unwrap();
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
        // A coin worth less than its place, the oldest, holds no shielding back.
        let mut open = Ledger::decode(Viewer::new(&seed, ADDRESSES), &view.encode()).unwrap();
        let coin = |address, value| wallet::Public { tx: [1; 64], index: address, address, value };
        let shields =
            |open: &Ledger| super::order(open, "move", &rpc::parse(r#"{"direction":"shield","amount":5}"#).unwrap());
        open.public = vec![coin(0, 1)];
        assert_eq!(shields(&open).map_err(|(code, _)| code), Err("funds"));
        open.public.push(coin(wallet::CHANGE, 50_000));
        assert_eq!(shields(&open).unwrap(), ("shield", vec![wallet::CHANGE.to_string(), "0.00000005".to_owned()]));
        assert_eq!(order(r#"{"direction":"unshield","amount":0}"#).map(|(command, _)| command), Err("amount"));
        let (command, rest) = order(r#"{"direction":"unshield","amount":150000000}"#).unwrap();
        assert_eq!((command, rest), ("unshield", vec![wallet::t_text(&view.t_addrs[0]), "1.5".to_owned()]));
        let home = wallet::t_text(&view.t_addrs[0]);
        let sending = |text: String| super::order(&view, "send", &rpc::parse(&text).unwrap()).map_err(|(code, _)| code);
        let paid = sending(format!(r#"{{"from":"public","to":"{home}","amount":150000000}}"#)).unwrap();
        assert_eq!(paid, ("pay-public", vec![home.clone(), "1.5".to_owned()]));
        assert_eq!(sending(r#"{"from":"public","to":"x","amount":5}"#.into()), Err("address"), "a private address");
        let name = "ab".repeat(32);
        let relay =
            |call: &str, text: String| super::order(&view, call, &rpc::parse(&text).unwrap()).map_err(|(code, _)| code);
        let word = crate::release::hex(&tx::Claim::new(&Identity::new([1; 32]), &view.t_addrs[0], 0, [1; 32]).encode());
        let bond = relay("relay-bond", format!(r#"{{"word":"{word}\n","amount":150000000}}"#));
        assert_eq!(bond, Ok(("relay-bond", vec![word.clone(), "1.5".to_owned()])));
        assert_eq!(relay("relay-bond", format!(r#"{{"word":"{word}"}}"#)), Err("amount"));
        assert_eq!(relay("relay-bond", format!(r#"{{"word":"{name}","amount":5}}"#)), Err("word"));
        assert_eq!(relay("relay-end", format!(r#"{{"name":"{name}"}}"#)), Ok(("relay-end", vec![name])));
        assert_eq!(relay("relay-end", r#"{"name":"ab"}"#.into()), Err("name"));
        let public = fee(&format!(r#"{{"for":"send","from":"public","to":"{home}","amount":5}}"#));
        assert_eq!(public, Ok(r#"{"fee":1000,"payments":1}"#.into()));
    }
}
