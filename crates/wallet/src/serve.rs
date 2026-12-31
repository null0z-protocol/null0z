//! `wallet serve <store> <node>`: the wallet as a process of its own beside the desktop app, so the app holds no
//! secret. Requests come on standard input, one JSON object a line, and each is
//! answered in order on standard output, one line: `{"id":n,"call":"...",...}` gets `{"id":n,"ok":{...}}` or
//! `{"id":n,"error":{"code":"...","message":"..."}}`. A line without an `id` is an event. What the wallet says as it
//! works goes to standard error.
//!
//! Unlocked, it keeps what reading takes (the store's key, the view keys, `nk`), which shows the balance and the
//! history and cannot spend. Each payment takes the passphrase again: the spend keys are made for it and wiped
//! after. After `IDLE` with no request but reads (`balance`, `activity`, `addresses`, `items`; `touch` counts) it wipes what it keeps and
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
//!   count this period: checks of it passed and reported, the stretches it was drawn in (`drawn`), and reports it made
//!   and owed; `pay_at` the block the period's pay comes at.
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
//!   number with no colon, by which an app tells the two. A payment in the open has `cancel`, `true` from when it can
//!   be cancelled, two blocks after it was sent, and `false` while its cancel waits. One `dropped` can be mined no
//!   longer; it has `cancelled`, `true`, if a block took its cancel or another payment of its coin, and not if its own
//!   block was on another chain. It has `unsure`, `true`, if the list cannot tell whether a block took it: another
//!   payment used its note too, and it was made before payments were kept with their IDs.
//!   What became of a token or an object is of kind `item`, one for each: `did` is `came`, `made` (this wallet its issuer),
//!   `bought`, `given`, `offered`, `sold`, `back` (from an offer), `changed` (it says something else now) or `gone`; `with` who
//!   has it now or was paid for it, an address or `null`; `price`, what is asked for one `offered` or was for one `sold`, else 0;
//!   and what it is, as in `items`. The first line of a transaction says what it did to the public balance: `amount` is what
//!   left it beside the `fee`, `got` what came, whatever was done, and `got` less the other two the whole change; the lines
//!   after it have 0 in all three. The payment that did it, and the coins it brought, have no lines of their own.
//!   A call to a full contract, `with`, is of kind `call`, the first line of its transaction, and what came of it is in the
//!   lines after it: `did` is `called`, and `refused` once a block has it and the contract said no. That one took its `fee`
//!   alone: what else left the balance lies on the first thing it gave, which is back in this wallet.
//!   What a payment from the notes did beside paying has one line in its place, with `"private":true` and the same fields,
//!   `amount` and `got` then of the private balance: of kind `item` what was `bought`, `given`, `offered` or taken `back` from
//!   its sale, and of kind `rule` a private contract `paid_in` or `called` by this wallet, or what was paid in `taken_back`.
//!   `to` is there where it paid another, as for `sent`, and what it is as in `items` where the wallet knows it: a contract
//!   may hold coins alone. A payment sent before the wallet kept this has the line it had.
//! - `cancel {"passphrase","payment"[,"direct"]}` → `{"txid"}`: cancels the payment in the open whose `id` in
//!   `activity` is `payment`, as `wallet cancel` does. It is `waiting` until the cancel is mined, and `mined` after all if it was first.
//! - `addresses` → `{"private":[{"whole","short"}],"public":[{"whole","short"}],"given"}`: `given` the index of the
//!   last address `new-address` gave out, 0 while only the wallet's own is.
//! - `login-ask {"link"}` → `{"site","text","ends","address","index","last"}`, locked or not: what a site's `nlz:login`
//!   link asks, for the person to read, until when, in seconds since 1970, and the address used there last, when;
//!   those three `null` at a site not signed in to, and while locked. `login {"link","passphrase"[,"address"]}` →
//!   `{"to","answer","address","index","last"}`, locked or not: the answer signed, and where on the web to send it as
//!   it is, which the app does. The address is the one used there last, at a new site one made for it alone, or with
//!   `address` that one of the wallet's own, 0 to 3. `logins` → `{"logins":[{"site","address","index","last"}]}`, the
//!   last used first.
//! - `action-ask {"link"}` → `{"site","ends","address","says","tokens":[{"name","issuer","marks"}]}`, locked or not: who
//!   asks in a site's `nlz:action` link, until when, of which address, and what signing it does, in the wallet's own
//!   words, a sentence each, with the tokens it is on or costs. `action {"link","passphrase"}` → `{"to","answer"}`,
//!   locked or not: the answer signed, and where on the web to send it as it is.
//! - An action that goes with a transaction needs the wallet open and an address it used at the site (`address`). Its
//!   `action-ask` answers `draft` in place of `says` and `tokens`: the web address of the site's draft of the transaction,
//!   whose text goes as `draft` with `action-ask` again and with `action`. The error `behind` says that the wallet has yet
//!   to read the block the draft was made at, and to ask once more in a moment. A draft that is not what the link asks is the
//!   error `draft`, and so is one in which the site's word for a thing stands for another kind than in what was signed
//!   before, or a kind has another word. Once the site has answered `taken`, with the transaction whole, in hex,
//!   `action-send {"transaction"}` → what `send` gives: it is signed and sent only if it is the one approved. After
//!   `node` or `relays` nothing has left, and it may be asked for again. A thing in a transaction that waits goes into
//!   another action once that one is cancelled, or two blocks after it was sent where no coin of the wallet's cancels
//!   it: only one of the two is mined.
//! - `contract-ask {"contract","words"[,"coins"][,"gives":[{"item"[,"amount"]}]]}`, `words` in hex, `coins` in units with
//!   those that lie on what is given, `amount` as `items` shows a token's → `{"asked","contract","coins","lays","fee","gives":[...],
//!   "least":{"coins","things":[...]},"beside":[...],"others":[{"to","coins","things":[...]}]}`: a call to a full contract, tried on this computer. It takes `coins`,
//!   `gives`, what it `lays` for what the contract keeps, and the fee, and brings back no less than `least`, or it takes the
//!   fee alone, whatever the contract does; `beside` came back here too and may turn out otherwise; `others` is what the
//!   contracts paid to other addresses when it was tried, which may turn out otherwise too. A token or an object is
//!   told as in `items`. `contract-call {"asked","passphrase"[,"direct"]}`, `asked` the number in the answer that
//!   was shown → what `send` gives: it signs that call as it was shown, once, and only the one asked about last.
//!   The error `asked` says that it does not wait, `contract` that there is none at the address, `refuses` that the
//!   contract says no or asks for more than a call may do, and `funds` that the coins are too few. After `node` or `relays`
//!   nothing has left. After any of them it is asked about again.
//! - `contract-ask {"link"}` → the same of the call a site asks for in an `nlz:call` link, made by the address this wallet
//!   used there last, with `"site","ends","address","site_pays","site_calls"` in it: `site_pays` says that a coin of the
//!   site's pays the `fee`, and `site_calls` that the site makes the call too, on what this address gives. The errors are
//!   those above, and those of `action-ask`; `item` says that the address does not hold what the call gives, `payer` that
//!   the site pays less than the fee, and `keeps` that the site's call does not give back all it is given.
//!   `contract-call` then gives `"to","answer"` alone, where on the web the `answer` goes and that, and sends nothing: once
//!   the site has answered `taken`, with the transaction in hex, that goes with `action-send` as an action's does.
//! - A private contract's rule is shown before anything is paid into it: `rule-read {"text"}`, a rule's text or a
//!   contract's → `{"rule","state":[...],"told":[...],"contract"}`, the names of the words it keeps and is told, and
//!   whether it is a contract's; locked or not. `rule-new {"passphrase","rule"}` → `{"text"}` makes a contract of it, and
//!   `rule-join {"passphrase","text"}` → `{}` follows another's: who has the text sees what the contract holds and calls it
//!   as its rule allows. `rule-file {"number"}` → `{"text"}`.
//! - `rule-list` → `{"contracts":[{"number","rule","own","holds":[{"state":[{"name","value","own"}],"coins","thing","back":{"height","own"},"paid_in","waits"}]}],
//!   "backs":[{"place","coins","thing","height","waits"}]}`: the contracts this wallet follows, each with its name there
//!   (`own`), what it holds and in which state, a `value` that is this wallet's name `own`; and what was paid in and comes
//!   back to it at `height`. `thing` is what lies beside the coins, told as in `items`, `null` with none and `{}` while
//!   it is not known. `back` is from which block who paid a sum in can take it back, whatever the rule says, and whether
//!   that is this wallet (`own`); `paid_in` that no call left it so. Where it is `false` nothing is known of that: who may
//!   end what a contract holds can pay in a sum that looks like what a call left.
//! - `rule-pay {"passphrase","number","coins","height"[,"item"[,"much"]][,"set":{...}]}` puts `coins` in, which come back
//!   from the block `height` if nothing was done with them, and `rule-call {"passphrase","number"[,"stays"][,"holds"][,"ends"]
//!   [,"to":{"address","coins"[,"much"]}][,"item"[,"much"]][,"set":{...}][,"tell":{...}]}` calls it: `stays` the coins it holds
//!   after and `holds` how much of the thing, both as they are if not given; `ends`, `true` if it does not go on; `to`, whom
//!   it pays; `item`, the place of a note of this wallet's that holds what is brought; `set`, words of its state by their
//!   names, and `tell`, those it is told, each a number, a name in hex or `me`. `rule-back {"passphrase","place"}` takes back
//!   what `backs` lists. Each → what `send` gives. `rule-ask {"for":"rule-pay"|"rule-call",...}`, the same with no passphrase →
//!   `{"fee","needs":[{"says","holds"}],"then"}`: what it costs, each condition of the rule and whether it holds, all of
//!   which must, and what the contract holds then, as one of `holds`, or `null`.
//! - `fee {"for":"send","to","amount"}` or `{"for":"move","direction","amount"}` → `{"fee"}`.
//! - `send {"passphrase","to","amount","memo"[,"direct"]}`, `to` a private, unified or public address; with
//!   `"from":"public"` the public coins pay a public `to` in the open, the fewest of one address's coins it needs,
//!   from the address that pays with the fewest, the change to an address never used (`wallet pay-public`), or a
//!   private `to` a note in one transaction, the coins and their change in the open (`wallet shield-to`), and `fee`
//!   takes `from` as `send` does. `"people":[{"to","amount","memo"},...]` in place of `to`, `amount` and `memo` pays
//!   each a note at a private or unified address, up to 15 of them in one transaction with one proof (`wallet pay` with
//!   a list), and `fee` takes it too; and
//!   `move {"passphrase","direction":"shield"|"unshield","amount"[,"direct"]}` → `{"txid","txids"}`: an amount more
//!   than one transaction holds goes in several, sent together, `txids` all their IDs, `txid` the first's, and `fee`
//!   is theirs together, with `payments` their number. One stopped part way answers those sent, which stand, with
//!   `left`, the units not paid, and `why`. Each part says `proving` as it begins. Each says what it
//!   waits for as it begins, `{"id":n,"event":"reading"|"chain"|"proving"|"sending"}`: the reading under way, the
//!   chain's last blocks, the proof, the relays. A payment spends the newest pool's notes, or else the pool before's, one pool a payment and its change
//!   kept there, and never moves a note first. `"direct":true` sends it to the node as it
//!   is, whatever relays there are, and reads for it there too when no path of them answers; without it a payment no
//!   three relays can be drawn for is the error `relays`.
//! - `move {"passphrase","direction":"pools"[,"now":true]}` → `{}`: the mover's step, as `wallet move` takes it, the
//!   first note `moves` counts moved, one transaction an unlock, a later call doing nothing (spec: "The pool
//!   schedule"); with `now`, as `wallet move now`, every note of an older pool, which ties the moves together. The
//!   wallet keeps no spend key between requests, so the app asks for it after an unlock while `moves` is above 0,
//!   never with a payment.
//! - `items {"from","count"[,"issuer"]}` → `{"items":[...],"offers":[...],"of":{"items","offers"}}`: the tokens and objects at the
//!   wallet's public addresses, and those it offers, of each `count` (50 if not given) from `from` on, the newest first, and how many
//!   there are; with `issuer`, an address, that one's alone, `of` too. Each has `item`, the code the calls below take; `holds`, the units under it; `issuer`; `marks` as the commands print
//!   them; `token`, `{"name","amount"}` or `null`; `object`, its data in hex or `null`; `nft`, what that says, `{"kind","number",
//!   "card","from"}`, or `null` where it is of no form (`docs/nfts.md`); `height`, the block it came there in, or `null`; and
//!   `waits`, whether a payment on its way spends it. One held has `address`, where it lies (`null` for change). An offer has
//!   `price`, `seller`, `buyer`, an address or `null`, and `offer`, the text for whoever may buy.
//! - `items` has `private` too, and `of` its number: the tokens and objects in the wallet's notes, each with `place`, which the
//!   calls below take, `coins` in the note beside it, `much`, how much of it as those calls take an amount, and `price`, what it is
//!   for sale for or `null`; one not known yet has no `issuer`, `marks`, `token`, `object` and `nft`. `item-shield {"passphrase","item"}`
//!   takes one of `items` into a note; `item-pay {"passphrase","place","to"[,"much"[,"memo"]]}` pays it, or `much` of a token, to a
//!   private address, and `item-unshield {"passphrase","place","to"[,"much"]}` takes it out to a public one.
//! - A private sale: `sale-make {"passphrase","place","price"[,"much"]}` puts one up; once a block holds that, `sale-file {"place"}`
//!   → `{"offer","lacks"}` gives the text for whoever is to buy, to be given again after `lacks` more notes on the chain where that is
//!   above 0; `sale-read {"offer"}` → what it offers, its `price` and the `coins` beside it, locked or not;
//!   `sale-buy {"passphrase","offer"}`; `sale-cancel {"passphrase","place"}`. All that send give what `send` gives, and `fee`
//!   takes them with `"for"` the call's name.
//! - `offer-read {"offer"}` → an offer's text as `offers` lists one but for `height` and `waits`, locked or not.
//! - `item-give {"passphrase","item","to"}`, `to` a public address; `offer-make {"passphrase","item","price"[,"buyer"]}`;
//!   `offer-buy {"passphrase","offer"}`, the text; `offer-cancel {"passphrase","item"}` → what `send` gives. `fee` takes the same
//!   with `"for"` the call's name.
//! - Events:
//!   `{"event":"node","state":"catching_up"|"up_to_date"|"behind"|"too_old"|"unreachable","height","end","peers":null}`
//!   (`end`: catching up, the node's last block once it gave its last headers, else `null`), once each time it changes
//!   (a node tells a wallet nothing of its peers), and `{"event":"locked"}`. `behind`: the node's chain ends below
//!   where this wallet last read, as a node still catching up does; the store's view is kept and the node asked again.
//!   `too_old`: a node answered and has later blocks, and by this computer's clock the last block this wallet read is
//!   too old to go on from by the relays' votes: what it shows is of then, and the node is asked again.
//!   `{"event":"update","needed"}`, once each time it changes: whether relays with a bond run a newer protocol than
//!   this wallet, which then needs an update: one that serve was started with by its name, or any two.
//!   `{"event":"arriving","arriving":[...]}`, the list `balance` gives, each time it changes.
//! - `balance`'s `arriving`: public payments no block holds yet that a relay signed, each `{"txid","amount","sent",
//!   "signed","relays","confirmed"}`: to the wallet, or `sent` by it, and then its line in `activity` has the last three
//!   too; one to the wallet itself is `sent` alone. `signed` of the `relays` registered signed it, and it is `confirmed` once they hold more
//!   than two thirds of the coins bonded. Not in `public` until a block holds it.
//!
//! Amounts are whole units, 10^-8 NLZ. Error codes: `locked`, `passphrase`, `words`, `funds`, `moving` (the two
//! newest pools hold too little until older notes move), `processor` (an arm64 processor without PMULL, the one
//! line before the program ends), `address`, `addresses`, `amount`, `memo`, `relays`, `waits`, `node`, `exists`, `name`, `port`,
//! `payment`, `nodes`, `link`, `ended`, `call`, `place` (none was given), `rule` (it does not say that, or does not allow it), `number` (no such
//! contract), `item` (none of that code, or a payment on its way spends it), `offer` (not one of this
//! network, not whole, or to another buyer), `gone` (what the offer was of is sold or taken back).
//! `waits` is `send`'s or `move`'s when the payment may have left and the node or relay did not say it has it: the
//! wallet lists it, keeps what it spends and sends it again, so asking for it again would pay twice.
//! When standard input closes the process wipes what it holds and ends at once, a following under way or not.
//! Provisional.

use crate::draft::Leave;
use crate::multi::{marked, placed};
use crate::rpc::lock as held;
use crate::{
    ADDRESSES, END, Followed, HALT, NEXT, PAUSE, REACHED, Reader, SERVING, TOR, WAIT, again, chain, connect, kept,
    learn, local, moved, random, send, short, site, tag, waiting, written,
};
use coinbase::Bonds;
use hash::Digest;
use keys::Seed;
use peer::Message;
use rpc::{Json, quote};
use std::collections::{BTreeMap, HashSet};
use std::fmt::Write as _;
use std::io::{self, ErrorKind, Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};
use wallet::arriving::{Arriving, Words};
use wallet::calling::{Calling, Ready, within};
use wallet::deed::{Act, Deed};
use wallet::offer::Lot;
use wallet::ruled::Contracted;
use wallet::told::Told;
use wallet::{Ledger, Node, Paid, Received, Sent};
use zeroize::{Zeroize, Zeroizing};

/// The calls about private contracts that send nothing.
const RULES: [&str; 6] = ["rule-read", "rule-new", "rule-join", "rule-file", "rule-list", "rule-ask"];

/// How long the wallet stays unlocked with no request.
const IDLE: Duration = Duration::from_secs(600);
/// Of how many new blocks one, drawn by lot, is where the wallet asks what a note holds that it was paid by another.
/// Asked as the block came, the question would tell the relay that answers in which block somebody was paid.
/// Provisional.
const ASKS: u64 = 20;
/// How often the view an unlock shows first is written while the wallet stays open; a lock writes it too. Provisional.
const SHOWN: Duration = Duration::from_mins(10);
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
const CALLS: [&str; 64] = [
    "new", "restore", "unlock", "lock", "change-passphrase", "touch", "new-address", "request", "aside", "asides", "back",
    "balance", "activity", "addresses", "fee", "send", "move", "calls", "use-node", "words-match", "relay-state",
    "relay-mine", "relay-owners", "reach", "relay-bond", "relay-end", "pays_public", "escrow-list", "escrow-pay",
    "escrow-release", "escrow-claim", "escrow-refund", "login-ask", "login", "logins", "action-ask", "action", "action-send",
    "cancel", "items", "offer-read", "item-give", "offer-make", "offer-buy", "offer-cancel", "contract-ask",
    "contract-call", "item-shield", "item-pay", "item-unshield", "sale-make", "sale-file", "sale-read", "sale-buy",
    "sale-cancel", "rule-read", "rule-new", "rule-join", "rule-file", "rule-list", "rule-ask", "rule-pay", "rule-call",
    "rule-back",
];
/// The calls that make, prove and send a payment, each as the wallet's command [`order`] gives.
const PAYING: [&str; 22] = [
    "send",
    "move",
    "relay-bond",
    "relay-end",
    "escrow-pay",
    "escrow-release",
    "escrow-claim",
    "escrow-refund",
    "cancel",
    "item-give",
    "offer-make",
    "offer-buy",
    "offer-cancel",
    "item-shield",
    "item-pay",
    "item-unshield",
    "sale-make",
    "sale-buy",
    "sale-cancel",
    "rule-pay",
    "rule-call",
    "rule-back",
];
/// The longest request, in bytes: one that holds a transaction in hex.
const LONGEST: usize = 1 << 18;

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
        leave: Mutex::new(None),
        call: Mutex::new(None),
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
            log("the requests ended", e);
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
    /// The account's leave for the transaction of the action approved last, until the site brings that (`action-send`)
    /// or the wallet locks.
    leave: Mutex<Option<Leave>>,
    /// The call to a full contract tried last and the request that asked for it, until it is signed (`contract-call`) or
    /// the wallet locks.
    call: Mutex<Option<Called>>,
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
    /// When the file `last` was last written since the unlock, and the block its view ends at.
    written: Option<(Instant, Digest)>,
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
            if !matches!(request.get("call").text(), Some("balance" | "activity" | "addresses" | "items")) {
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
                let matches = wallet::seed(text("words").unwrap_or_default()).is_some_and(|seed| self.holds(&seed));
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
            Some(call @ ("activity" | "items")) => self.listed(call, request),
            Some(call) if site::CALLS.contains(&call) => self.site(id, call, request, passphrase),
            Some("addresses") => {
                let open = held(&self.open);
                let reader = &open.as_ref().ok_or_else(|| wrong("locked", "the wallet is locked"))?.reader;
                Ok(addresses(reader, self.last_given()))
            }
            Some("calls") => Ok(Zeroizing::new(format!(r#"{{"calls":[{}]}}"#, CALLS.map(quote).join(",")))),
            Some("fee") => {
                let opened = requested(request)?;
                self.viewed(|view, reader| fee(view, reader, opened.as_ref().unwrap_or(request)))
            }
            Some("move") if request.get("direction").text() == Some("pools") => {
                let seed = self.seed(passphrase()?)?;
                self.pools(&seed, request.get("now") == &Json::Bool(true))
            }
            Some("escrow-list") => self.shown(|view, _| Ok(escrows(view))),
            Some("sale-read") => Ok(read(&for_sale(request)?)),
            Some("sale-file") => self.viewed(|view, _| to_hand_on(view, request)),
            Some("offer-read") => Ok(Zeroizing::new(format!("{{{}}}", offered(&lot(request)?)))),
            Some(call) if RULES.contains(&call) => self.rules(call, request, passphrase),
            Some("contract-ask") => self.tries(request),
            Some("contract-call") => self.calls(id, request, &*self.seed(passphrase()?)?),
            Some(call) if PAYING.contains(&call) => {
                let seed = self.seed(passphrase()?)?;
                let opened = requested(request)?;
                let (command, rest) = self.viewed(|view, _| order(view, call, opened.as_ref().unwrap_or(request)))?;
                ASKED.store(id, Ordering::Relaxed);
                self.paid(&seed, command, &rest, request.get("direct") == &Json::Bool(true))
            }
            _ => Err(wrong("call", "no such call")),
        }
    }

    /// The answer to a call of [`RULES`].
    fn rules<'a>(&self, call: &str, request: &Json, passphrase: impl Fn() -> Result<&'a str, Wrong>) -> Answer {
        let text = |key| request.get(key).text().unwrap_or_default();
        match call {
            "rule-read" => ruled(text("text")),
            "rule-list" => self.shown(|view, _| Ok(contracts(view))),
            "rule-ask" => self.viewed(|view, reader| rule_asked(view, reader, request)),
            "rule-file" => self.viewed(|view, _| {
                let number = request.get("number").number().unwrap_or(0).to_string();
                let text = crate::rules::known(view, &number).map_err(|e| refused(&e))?.text();
                Ok(Zeroizing::new(format!(r#"{{"text":{}}}"#, quote(&text))))
            }),
            _ => {
                let seed = self.seed(passphrase()?)?;
                let key = wallet::store_key(&seed);
                if call == "rule-join" {
                    crate::rules::join(&seed, &key, self.store, text("text")).map_err(|e| refused(&e))?;
                    return Ok(Zeroizing::new("{}".into()));
                }
                let new = |view: &Ledger, _: &Reader| {
                    crate::rules::new(&seed, &key, self.store, view, text("rule")).map_err(|e| refused(&e))
                };
                Ok(Zeroizing::new(format!(r#"{{"text":{}}}"#, quote(&self.viewed(new)?))))
            }
        }
    }

    /// What became of the wallet's coins and things, or the things it has: `count` of them after the `from` newest.
    fn listed(&self, call: &str, request: &Json) -> Answer {
        let number = |field| request.get(field).number();
        let part = (number("from").unwrap_or(0), number("count").unwrap_or(50));
        if call == "items" {
            let issuer = issuer(request)?;
            return self.shown(|view, _| Ok(items(view, part, issuer)));
        }
        self.shown(|view, reader| {
            let sent = crate::unmined(&reader.key, self.store);
            let sent: Vec<_> = sent.iter().filter_map(|tx| tx::Tx::decode(tx)).collect();
            Ok(activity(view, home(reader), part, &self.arriving(view), &sent))
        })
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

    /// The answer to `call`, one of [`site::CALLS`], numbered `id`: none opens the wallet, and `logins` alone needs it
    /// open.
    fn site<'a>(&self, id: u64, call: &str, request: &Json, passphrase: impl Fn() -> Result<&'a str, Wrong>) -> Answer {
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
                    // Each reading asks for it again.
                    let _ = open.reader.watch(self.store);
                }
                Ok(answer)
            }
            "action-ask" | "action" => {
                let draft = request.get("draft").text();
                let drafted = |ledger: &Ledger, reader: &Reader| site::drafted(link, draft, ledger, reader, self.store);
                let drafted = if site::goes(link)? { self.viewed(drafted)? } else { None };
                let asked = site::action_asked(link, drafted.as_ref())?;
                if call == "action-ask" {
                    return Ok(asked);
                }
                let (answer, leave) = site::act(&*self.seed(passphrase()?)?, link, drafted.as_ref(), self.store)?;
                *held(&self.leave) = leave;
                Ok(answer)
            }
            "action-send" => {
                ASKED.store(id, Ordering::Relaxed);
                self.acted(request.get("transaction").text().unwrap_or_default())
            }
            _ => {
                let open = held(&self.open);
                let reader = &open.as_ref().ok_or_else(|| wrong("locked", "the wallet is locked"))?.reader;
                site::listed(&reader.key, self.store)
            }
        }
    }

    /// Every file this program keeps for the wallet, the words last: what `aside` and `back` move.
    fn files(&self) -> [PathBuf; 20] {
        let store = self.store;
        [
            store.to_path_buf(),
            store.with_extension("new"),
            wallet::birthday_file(store),
            store.with_extension("given"),
            store.with_extension("last"),
            store.with_extension("sent"),
            store.with_extension("logins"),
            store.with_extension("kinds"),
            store.with_extension("forms"),
            store.with_extension("contracts"),
            store.with_extension("unworked"),
            store.with_extension("trial"),
            store.with_extension("bare"),
            crate::beside(store),
            crate::rpc::beside(store, "known"),
            crate::rpc::beside(store, "known.new"),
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
        let sealed = wallet::lock(seed, passphrase, *random::<28>().map_err(|e| failed(&e))?)
            .ok_or_else(|| wrong("passphrase", "use only letters, digits and signs on an English keyboard"))?;
        let new = self.words.with_extension("new");
        let mut file = std::fs::File::create(&new).map_err(|e| failed(&e))?;
        file.write_all(sealed.as_bytes()).and_then(|()| file.sync_all()).map_err(|e| failed(&e))?;
        std::fs::rename(new, &self.words).map_err(|e| failed(&e))
    }

    /// Whether the store is this seed's: it opens under the key the seed makes.
    fn holds(&self, seed: &Seed) -> bool {
        let sealed = std::fs::read(self.store).unwrap_or_default();
        wallet::stored(&wallet::store_key(seed), wallet::Kept::View, &sealed).is_some()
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
        wallet::unlock(sealed.trim(), passphrase).map_err(|why| match why {
            wallet::Unlocked::Passphrase => wrong("passphrase", &why.to_string()),
            _ => wrong("words", &why.to_string()),
        })
    }

    /// Keeps what reading takes for the wallet of `seed`, and the store's view, which answers until the chain is
    /// read; the chain is followed from the store at once.
    fn opened(&self, seed: &Seed) {
        let reader = Arc::new(Reader::new(seed, self.store));
        // Each reading asks for it again.
        let _ = reader.watch(self.store);
        let kept = |file: &Path, kind| {
            let view = wallet::stored(&reader.key, kind, &std::fs::read(file).ok()?)?;
            let mut view = Ledger::decode(reader.viewer.clone(), &view)?;
            view.sites = Arc::clone(&reader.sites);
            Some(view)
        };
        let (view, early) = match kept(self.store, wallet::Kept::View) {
            Some(kept) => (Some(kept), None),
            None => (None, born(&reader, self.store)),
        };
        let last = kept(&self.store.with_extension("last"), wallet::Kept::Shown);
        let last = last.filter(|last| view.as_ref().is_none_or(|view| last.end.height > view.end.height));
        // A following stopped by the last lock ends at its next block: it has, once this is held, so clearing the
        // flag lets no read go on with the keys of before.
        let _one = held(&self.following);
        HALT.store(false, Ordering::Relaxed);
        // A lock that came while a call was tried may have left it kept: an opening keeps none.
        held(&self.call).take();
        *held(&self.open) = Some(Open {
            reader,
            view,
            early,
            last,
            written: None,
            read: false,
            went: false,
            moved: false,
            ready: None,
        });
        held(&self.told).clear();
    }

    /// Wipes what reading takes, and stops a following under way, which holds a copy of it:
    /// whether the wallet was open. What it showed last is kept for the next unlock.
    fn shut(&self) -> bool {
        HALT.store(true, Ordering::Relaxed);
        held(&self.leave).take();
        held(&self.call).take();
        let open = held(&self.open).take();
        if let Some(Open { reader, view: Some(view), read: true, written, .. }) = &open
            && written.is_none_or(|(_, id)| id != view.end.id)
        {
            self.keeps_shown(reader, view);
        }
        open.is_some()
    }

    /// Writes what the next unlock shows until it has read the chain again. One that cannot be written leaves the
    /// store's view to show.
    fn keeps_shown(&self, reader: &Reader, view: &Ledger) {
        let last = random::<12>().map(|nonce| wallet::store(&reader.key, wallet::Kept::Shown, &view.encode(), *nonce));
        let at = self.store.with_extension("last");
        if let Err(e) = last.and_then(|last| crate::alone(self.store, || crate::replace(self.store, &at, &last))) {
            log("the last view is not written", &e);
        }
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
        let first = first
            && !matches!(command, "pay-public" | "shield" | "shield-to" | "cancel")
            && !crate::offers::COMMANDS.contains(&command);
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
        if direct {
            followed.1 = crate::itself(followed.1, &nodes).map_err(|e| unreached(&e))?;
        }
        followed.0.sent.extend(self.awaited());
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
        let saved = std::fs::read(self.store)
            .ok()
            .and_then(|sealed| wallet::stored(&reader.key, wallet::Kept::View, &sealed))?;
        let stored = Ledger::decode(reader.viewer.clone(), &saved)?;
        let mut open = held(&self.open);
        let open = open.as_mut().filter(|open| open.read && Arc::ptr_eq(&open.reader, reader))?;
        let (_, node) = open.ready.take().filter(|(at, _)| at.elapsed() < FRESH)?;
        let mut view = open.view.as_ref()?.copied()?;
        view.sent_since(&stored);
        view.sent.extend(self.awaited());
        Some((view, node, Some(saved)))
    }

    /// The transaction of the action approved last, as one sent, while the site may still bring it (`Leave::waits`).
    fn awaited(&self) -> Option<Sent> {
        held(&self.leave).as_ref()?.waits().cloned()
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
        let contracts = crate::rules::kept(&reader.key, self.store).ok()?;
        let mut most = None::<Followed>;
        for at in nodes.split(',') {
            // A copy, so the view goes on answering meanwhile.
            let view = held(&self.open).as_ref().filter(|open| open.read)?.view.as_ref()?.copied()?;
            // One followed since is read for from where it began.
            if !view.follows(&contracts) {
                return None;
            }
            let end = view.end.id;
            match kept(reader, self.store, at, Some(view)) {
                Ok(Some(followed)) if !all => return Some(followed),
                Ok(Some(mut followed)) if most.as_ref().is_none_or(|most| followed.0.end.total > most.0.end.total) => {
                    if followed.0.end.id != end {
                        let _write = held(&self.writing);
                        let drawn = random::<8>().is_ok_and(|lot| u64::from_le_bytes(*lot).is_multiple_of(ASKS));
                        let unseen = drawn && (!followed.1.path.is_empty() || local(at));
                        let node = unseen.then_some(&mut followed.1);
                        if let Err(e) = learn(&reader.key, self.store, &mut followed.0, node) {
                            log("what a note holds is not known yet", &e);
                        }
                    }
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

    /// Whether anything was sent at `height` or later that is not in `before`, as [`Self::lists`] says it.
    fn went(&self, reader: &Arc<Reader>, before: &[Sent], height: u64) -> bool {
        self.lists(reader, |sent| sent.at >= height && before.iter().all(|of| of.key != sent.key))
    }

    /// Takes into the open view what the store says was sent, so a payment shows at once and not from the next
    /// following: also one whose sending ended in an error. Returns whether the store lists one that `is`, or true if
    /// it does not say.
    fn lists(&self, reader: &Arc<Reader>, is: impl Fn(&Sent) -> bool) -> bool {
        let stored =
            std::fs::read(self.store).ok().and_then(|sealed| wallet::stored(&reader.key, wallet::Kept::View, &sealed));
        let Some(stored) = stored.and_then(|saved| Ledger::decode(reader.viewer.clone(), &saved)) else { return true };
        let mut open = held(&self.open);
        let open = open.as_mut().filter(|open| Arc::ptr_eq(&open.reader, reader));
        if let Some(view) = open.and_then(|open| open.view.as_mut()) {
            view.sent_since(&stored);
        }
        stored.sent.iter().any(is)
    }

    /// Signs and sends the transaction `wire`, in hex, which the site gave once it took the answer to the action
    /// approved last. It is taken only as the one approved, and the leave for it serves once; where nothing has left the
    /// wallet it stays, to be asked for again.
    fn acted(&self, wire: &str) -> Answer {
        let leave = held(&self.leave).take().filter(|leave| leave.waits().is_some());
        let leave = leave.ok_or_else(|| wrong("draft", "no action waits for a transaction"))?;
        let signed = login::bytes(wire).and_then(|wire| leave.signed(&wire));
        let (tx, paid) = signed.ok_or_else(|| wrong("draft", "the site's transaction is not the one approved"))?;
        let nonce = crate::stamp(&tx);
        let (_one, _write) = (held(&self.following), held(&self.writing));
        match self.at_end(false) {
            Ok((reader, followed)) => self.left(&reader, followed, (tx, nonce, paid), leave),
            Err(why) => {
                self.stays(leave);
                Err(why)
            }
        }
    }

    /// The chain read to its end, and the link to the node that gave it, or to the node itself where a transaction goes to
    /// it as it is. Asked for under `following` and `writing`.
    fn at_end(&self, direct: bool) -> Result<(Arc<Reader>, Followed), Wrong> {
        let reader = held(&self.open).as_ref().map(|open| Arc::clone(&open.reader));
        let reader = reader.ok_or_else(|| wrong("locked", "the wallet is locked"))?;
        let nodes = held(&self.node).clone();
        let read = || chain(&reader, self.store, &nodes, &[], !direct);
        let mut followed = self.onward(&reader, false).map_or_else(read, Ok).map_err(|e| unreached(&e))?;
        if direct {
            followed.1 = crate::itself(followed.1, &nodes).map_err(|e| unreached(&e))?;
        }
        Ok((reader, followed))
    }

    /// Tries the call to a full contract that `request`, numbered `id`, names and keeps it for `contract-call`: what it
    /// does.
    fn tries(&self, request: &Json) -> Answer {
        *held(&self.call) = None;
        let (_one, _write) = (held(&self.following), held(&self.writing));
        let (reader, (ledger, mut node, _)) = self.at_end(false)?;
        let (calling, site) = if let Some(link) = request.get("link").text() {
            let (calling, asked, to) = site::call(link, &ledger, &reader.key, self.store)?;
            (calling, Some((asked, to)))
        } else {
            (calling(&ledger, request)?, None)
        };
        let asks = within(Instant::now() + WAIT, |question| node.answer(question));
        let ready = calling.ready(&ledger, asks).map_err(|e| refused(&e))?;
        Ok(self.waits(ready, site))
    }

    /// Keeps a call that was tried until it is signed, and tells what it does and the number it waits under.
    fn waits(&self, ready: Ready, site: Option<(login::Request, String)>) -> Zeroizing<String> {
        static CALLS: AtomicU64 = AtomicU64::new(1);
        let number = CALLS.fetch_add(1, Ordering::Relaxed);
        let does = called(number, &ready, site.as_ref().map(|(asked, _)| asked));
        *held(&self.call) = held(&self.open).is_some().then_some(Called { number, ready, site });
        does
    }

    /// Signs the call that `request`, numbered `id`, names, which is then gone whatever comes of it, and sends it.
    fn calls(&self, id: u64, request: &Json, seed: &Seed) -> Answer {
        ASKED.store(id, Ordering::Relaxed);
        let asked = request.get("asked").number();
        let waits = held(&self.call).take_if(|call| Some(call.number) == asked);
        let Called { ready, site, .. } = waits.ok_or_else(|| wrong("asked", "that call does not wait to be signed"))?;
        // Any page can ask in a site's name. So the site named takes the call first, and it goes with `action-send`.
        if let Some((request, to)) = site {
            let (leave, tx) = Leave::call(seed, &request, ready).map_err(|e| failed(&e))?;
            let answer = site::answers(seed, &request, &tx)?;
            self.stays(leave);
            return Ok(Zeroizing::new(format!(r#"{{"to":{},"answer":{}}}"#, quote(&to), quote(&answer))));
        }
        let made = crate::contracts::signed(ready, seed).map_err(|e| failed(&e))?;
        let key = made.0.id();
        let (_one, _write) = (held(&self.following), held(&self.writing));
        let (reader, (ledger, mut node, saved)) = self.at_end(request.get("direct") == &Json::Bool(true))?;
        step("sending");
        let sent = crate::public_sent(&reader, self.store, (&ledger, &mut node, saved), vec![made]);
        answered(sent, self.lists(&reader, |sent| sent.key == key))
    }

    /// Sends the transaction `made` by `leave`, which stays unless it may have left the wallet.
    fn left(&self, reader: &Arc<Reader>, followed: Followed, made: (tx::Tx, u64, Paid), leave: Leave) -> Answer {
        let (ledger, mut node, saved) = followed;
        let id = made.0.id();
        step("sending");
        let sent = crate::public_sent(reader, self.store, (&ledger, &mut node, saved), vec![made]);
        // Brought a second time it is listed since the first, by which it may be mined though no relay takes it now.
        let went = self.lists(reader, |sent| sent.key == id);
        let answer = answered(sent, went).map_err(|(code, why)| (if went { "waits" } else { code }, why));
        if answer.as_ref().is_err_and(|(code, _)| *code != "waits") {
            self.stays(leave);
        }
        answer
    }

    /// Keeps `leave` for when the site's transaction is brought again, but not in a wallet locked meanwhile.
    fn stays(&self, leave: Leave) {
        if held(&self.open).is_some() {
            *held(&self.leave) = Some(leave);
        }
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
        let (mut last, mut seen, mut old) = (None::<Instant>, Weak::<Reader>::new(), false);
        while !self.done.load(Ordering::Relaxed) {
            std::thread::sleep(TICK);
            if self.outdated() != old {
                old = !old;
                tell(&format!(r#"{{"event":"update","needed":{old}}}"#));
            }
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

    /// Whether bonded relays run a newer protocol (`wallet::outdated`), by the chain as last followed, or as the
    /// store has it: a wallet whose chain went on under newer rules follows it no more.
    fn outdated(&self) -> bool {
        let named = node_names(self.started);
        if let Some((relays, ..)) = &*held(&self.relays) {
            return wallet::outdated(&relays.counts(), &named);
        }
        let open = held(&self.open);
        let view = open.as_ref().and_then(|open| open.view.as_ref().or(open.early.as_ref()));
        view.is_some_and(|view| wallet::outdated(&view.bonded_now(), &named))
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
            // It is asked again, the store's view kept.
            Err(e) => return self.event(stopped(&e), None),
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
        // Not with each block: one every few seconds would wear the disk and stamp the file with each of them.
        let mut written = held(&self.open).as_ref().and_then(|open| open.written);
        if written.is_none_or(|(at, id)| id != view.end.id && at.elapsed() >= SHOWN) {
            self.keeps_shown(&reader, &view);
            written = Some((Instant::now(), view.end.id));
        }
        // The first following's link is listened on; each after it is left for a payment in the open.
        let (listening, mut node) = (self.listening.swap(true, Ordering::Relaxed), Some(node));
        if let Some(open) = held(&self.open).as_mut().filter(|open| Arc::ptr_eq(&open.reader, &reader)) {
            (open.view, open.read, open.last, open.written) = (Some(view), true, None, written);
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
        let stored =
            std::fs::read(self.store).ok().and_then(|sealed| wallet::stored(&reader.key, wallet::Kept::View, &sealed));
        if let Some(stored) = stored.and_then(|stored| Ledger::decode(reader.viewer.clone(), &stored)) {
            view.sent_since(&stored);
        }
        // A payment sent again goes by the relays, also after one sent directly: that choice was for the one payment,
        // and one that went by relays, handed to the node as it is, would show whose it was. A refusal
        // here is no sign of the node.
        let nodes = held(&self.node).clone();
        if let Err(e) = again(&reader.key, self.store, view, (node, &nodes)) {
            log("a payment is not sent again", &e);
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

/// What the wallet sent from its notes and is not yet mined, with the fees: what public coins paid, a shielding or a
/// note to another, spends none of them. What comes to it with the same payment pays the fee first.
fn pending_out(view: &Ledger, reader: &Reader) -> u64 {
    let home = home(reader);
    let out = view.paid.iter().filter(|paid| view.waits(paid) && !paid.open && !paid.public);
    let out = out.map(|paid| match paid.deed {
        Some(deed) => (deed.amount + paid.fee).saturating_sub(deed.got),
        None if Some(paid.owner) == home => 0,
        None => paid.amount + paid.fee,
    });
    out.sum()
}

/// The owner tag of address 0, which a shielding pays.
fn home(reader: &Reader) -> Option<Digest> {
    reader.viewer.addresses().first().map(|address| address.owner)
}

/// The wallet's history, newest first, from `from` and `count` long. A payment from the notes to `home`, address 0,
/// is a move between the wallet's own pools (or a saving): one `moved` line, the note it made left out. One that did
/// something else ([`Deed`]) has the line of that.
fn activity(
    view: &Ledger,
    home: Option<Digest>,
    (from, count): (u64, u64),
    arriving: &[Arriving],
    sent: &[tx::Tx],
) -> Zeroizing<String> {
    let mut items: Vec<(u64, String)> = vec![];
    // What each transaction did with tokens and objects, those on their way as the view stands.
    let mut did: BTreeMap<Digest, Vec<Told>> = BTreeMap::new();
    for told in &view.history {
        did.entry(told.tx).or_default().push(told.clone());
    }
    let on_way: BTreeMap<Digest, Vec<Told>> = sent.iter().map(|tx| (tx.id(), view.tells(tx, None, 0))).collect();
    // What came to the wallet: its notes, and those it has spent since.
    let kept = view.notes.iter().filter(|(coin, _)| view.own(coin) && !view.change(coin)).map(|(coin, _)| {
        let (position, height, value, memo) = (coin.position, coin.height, coin.note.value, coin.note.memo);
        Received { position, height, value, mined: wallet::mined(coin), memo }
    });
    let moved = |paid: &&wallet::Paid| !paid.public && Some(paid.owner) == home && paid.deed.is_none();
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
            _ if paid.public && Some(paid.owner) == home => ("shielded", String::new()),
            Some(t_addr) if paid.open => ("sent_public", format!(r#","to":{}"#, quote(&wallet::t_text(&t_addr)))),
            _ if moved(&paid) => ("moved", String::new()),
            Some(t_addr) => ("unshielded", format!(r#","to":{}"#, quote(&wallet::t_text(&t_addr)))),
            None => ("sent", format!(r#","to":"{}""#, tag(&paid.owner))),
        };
        let mined = paid.mined.map_or("null".into(), |at| at.to_string());
        let by = arriving.iter().find(|to| to.sent && paid.mined.is_none() && to.tx == paid.nullifier);
        let by = by.map_or_else(String::new, |Arriving { signed, relays, confirmed, .. }| {
            format!(r#","signed":{signed},"relays":{relays},"confirmed":{confirmed}"#)
        });
        let cancel = match () {
            () if view.cancelled(&paid.nullifier) => r#","cancel":false"#,
            () if view.cancels(&paid.nullifier).is_some() => r#","cancel":true"#,
            () if paid.ended => r#","cancelled":true"#,
            () => "",
        };
        let unsure = if view.unsure(paid) { r#","unsure":true"# } else { "" };
        // One in the open is named by its transaction's ID.
        let things = did.remove(&paid.nullifier).or_else(|| on_way.get(&paid.nullifier).cloned());
        if let Some(things) = things.filter(|things| !things.is_empty() && state != "dropped") {
            let rest = format!(r#""height":{mined},"state":"{state}"{by}{cancel}"#);
            items.extend(happened(&things, &rest).map(|item| (at, item)));
            continue;
        }
        if let Some(deed) = &paid.deed {
            let to = if Some(paid.owner) == home || deed.act == Act::Bought { String::new() } else { to };
            items.push((at, done(view, paid, deed, &format!(r#""height":{mined},"state":"{state}"{unsure}{to}"#))));
            continue;
        }
        let (id, amount, fee, memo) = (rpc::hex(&paid.nullifier), paid.amount, paid.fee, quote(&written(&paid.memo)));
        let item = format!(
            r#""kind":"{kind}","id":"{id}","amount":{amount},"fee":{fee},"height":{mined},"memo":{memo},"state":"{state}"{unsure}{to}{by}{cancel}"#
        );
        items.push((at, item));
    }
    // What others did, and what a wallet made again from its words did before.
    for things in did.values() {
        let at = things[0].height;
        items.extend(happened(things, &format!(r#""height":{at},"state":"mined""#)).map(|item| (at, item)));
    }
    items.extend(came(view));
    items.sort_by_key(|(at, _)| std::cmp::Reverse(*at));
    let page =
        items.into_iter().skip(usize::try_from(from).unwrap_or(usize::MAX)).take(usize::try_from(count).unwrap_or(0));
    let page: Vec<String> = page.map(|(_, item)| format!("{{{item}}}")).collect();
    Zeroizing::new(format!(r#"{{"items":[{}]}}"#, page.join(",")))
}

/// The line of `activity` for `paid`, whose `deed` it tells, `rest` being what every line has.
fn done(view: &Ledger, paid: &Paid, deed: &Deed, rest: &str) -> String {
    let Deed { act, price, amount, got, .. } = deed;
    let kind = if act.ruled() { "rule" } else { "item" };
    let (id, fee, memo) = (rpc::hex(&paid.nullifier), paid.fee, quote(&written(&paid.memo)));
    let of = note::Thing { asset: deed.asset, amount: deed.much };
    let what = crate::rules::beside(view, &of).map_or_else(String::new, |asset| format!(",{}", thing(&asset)));
    format!(
        r#""kind":"{kind}","did":"{}","private":true,"id":"{id}","amount":{amount},"got":{got},"fee":{fee},"price":{price},"memo":{memo},{rest},"with":null{what}"#,
        act.word()
    )
}

/// The lines of `activity` for the coins that came to a public address, each with its height: not what the wallet's own
/// unshielding paid it, change in the open, or what came with a token or an object, which that one's line counts.
fn came(view: &Ledger) -> Vec<(u64, String)> {
    let mut items = vec![];
    let told: HashSet<_> = view.history.iter().map(|told| told.tx).collect();
    let change = |tx: &Digest| view.moves.iter().any(|coin| coin.spent && coin.tx == *tx);
    for coin in view.moves.iter().filter(|coin| !coin.spent && !change(&coin.tx)) {
        let Some(t_addr) = view.payable(coin.address) else { continue };
        let listed = crate::listed(&t_addr);
        let own = view.paid.iter().any(|p| p.owner == listed && p.mined == Some(coin.height) && p.amount == coin.value);
        if !own && !told.contains(&coin.tx) {
            let (id, amount, at) = (format!("{}:{}", rpc::hex(&coin.tx), coin.index), coin.value, coin.height);
            items.push((
                at,
                format!(
                    r#""kind":"received","id":"{id}","amount":{amount},"fee":0,"height":{at},"memo":"","state":"mined""#
                ),
            ));
        }
    }
    items
}

/// The lines of `activity` for one transaction, its call to a contract and what it did with tokens and objects, `rest` being
/// what they share.
fn happened<'a>(things: &'a [Told], rest: &'a str) -> impl Iterator<Item = String> + 'a {
    (0..).zip(things).map(move |(n, told)| {
        let id = rpc::hex(&told.tx) + &if n == 0 { String::new() } else { format!("-{n}") };
        let Told { price, amount, got, fee, .. } = told;
        let (did, kind) = (told.did.word(), if told.asset.is_some() { "item" } else { "call" });
        let is = told.asset.as_ref().map_or_else(String::new, |asset| format!(",{}", thing(asset)));
        let with = told.with.map_or("null".into(), |with| quote(&wallet::t_text(&with)));
        format!(
            r#""kind":"{kind}","did":"{did}","id":"{id}","amount":{amount},"got":{got},"fee":{fee},"price":{price},"memo":"",{rest},"with":{with}{is}"#
        )
    })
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

/// The names in `nodes`, each `<address>` or `<address>=<name>`.
fn node_names(nodes: &str) -> Vec<[u8; 32]> {
    nodes.split(',').filter_map(|node| crate::release::name(node.split_once('=')?.1.trim())).collect()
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
        count.stretches,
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
fn fee(view: &Ledger, reader: &Reader, request: &Json) -> Answer {
    if let Some(call) = request.get("for").text().filter(|call| crate::items::PRIVATE.contains(call)) {
        let (command, rest) = order(view, call, request)?;
        let rest: Vec<&str> = rest.iter().map(String::as_str).collect();
        let own = reader.viewer.addresses().into_iter().next().ok_or_else(|| wrong("node", "no address"))?;
        let fee = crate::items::fee(command, &rest, own, view).map_err(|e| refused(&e))?;
        return Ok(Zeroizing::new(format!(r#"{{"fee":{fee},"payments":1}}"#)));
    }
    if let Some(call) = request.get("for").text().filter(|call| crate::offers::COMMANDS.contains(call)) {
        let (command, rest) = order(view, call, request)?;
        let rest: Vec<&str> = rest.iter().map(String::as_str).collect();
        let fee = crate::offers::fee(command, &rest, view).map_err(|e| refused(&e))?;
        return Ok(Zeroizing::new(format!(r#"{{"fee":{fee},"payments":1}}"#)));
    }
    let scale = view.scale();
    if let (Some("send"), Json::List(people)) = (request.get("for").text(), request.get("people")) {
        let amounts: Vec<u64> = people.iter().map(|one| one.get("amount").number().unwrap_or(0)).collect();
        let (pays, all) = (several(people)?.len(), amounts.iter().try_fold(0u64, |sum, one| sum.checked_add(*one)));
        let (fee, payments) = if request.get("from").text() == Some("public") {
            let loose: Vec<_> = view.loose().cloned().collect();
            let gathered = all.and_then(|all| wallet::gather(&loose, all, pays, view.end.height, scale));
            (gathered.ok_or_else(|| refused(&short(view)))?.1, 1)
        } else {
            let room = all.map_or(pays, |all| view.room(pays, all));
            let chosen = crate::chosen(view, None, (room, 0), &amounts, true).map_err(|e| refused(&e))?;
            let fee = chosen.iter().try_fold(0u64, |sum, (_, fee, ..)| sum.checked_add(*fee));
            (fee.ok_or_else(|| wrong("amount", "the fees are more than an amount holds"))?, chosen.len())
        };
        return Ok(Zeroizing::new(format!(r#"{{"fee":{fee},"payments":{payments}}}"#)));
    }
    let amount = request.get("amount").number().ok_or_else(|| wrong("amount", "a whole number of units"))?;
    // A payment spends the two newest pools' notes, so its fee is reckoned on them.
    let chosen = |pays| wallet::parts(view.free(), pays, amount, 0, scale).and_then(|parts| fees(&parts));
    let open = |coins, outputs| tx::open_bytes(coins, 1, outputs, view.end.height);
    let (from_public, to_public) =
        (request.get("from").text() == Some("public"), request.get("to").text().is_some_and(public));
    let fee = match (request.get("for").text(), request.get("direction").text()) {
        (Some("send"), _) if from_public && !to_public => {
            let loose: Vec<_> = view.loose().cloned().collect();
            let chosen = wallet::gather(&loose, amount, 1, view.end.height, scale).map(|(_, fee)| (fee, 1));
            chosen.or_else(|| Some((wallet::fee_at(0, 1, open(1, 1), scale)?, 1)))
        }
        (Some("send"), _) if from_public => {
            let chosen = wallet::public_parts(&view.public, amount, view.end.height, scale);
            chosen.map_or_else(|| Some((wallet::fee_at(0, 0, open(1, 2), scale)?, 1)), |parts| fees(&parts))
        }
        (Some("send"), _) => chosen(if to_public { 0 } else { view.room(1, amount) }),
        // One transaction: the seller's note, its pointer and the arbiter's note.
        (Some("escrow-pay"), _) => amount
            .checked_add(wallet::escrow::LEAST)
            .and_then(|paid| wallet::choose(view.free(), 3, paid, 0, scale))
            .map(|(_, fee)| (fee, 1)),
        (Some("move"), Some("unshield")) => chosen(0),
        (Some("move"), Some("shield")) => {
            let loose: Vec<_> = view.loose().cloned().collect();
            let parts = wallet::fullest(&loose, scale)
                .and_then(|first| wallet::shieldings(&loose, first, Some(amount), view.end.height, scale));
            // With no coins to shield, the fee one coin's shielding would pay.
            parts.map_or_else(|| Some((wallet::shield_fee(amount, open(1, 1), scale)?, 1)), |parts| fees(&parts))
        }
        _ => return Err(wrong("call", "for is send, move or escrow-pay, and a move's direction shield or unshield")),
    };
    let (fee, payments) = fee.ok_or_else(|| refused(&waiting(view)))?;
    Ok(Zeroizing::new(format!(r#"{{"fee":{fee},"payments":{payments}}}"#)))
}

/// Each escrow the wallet is in, as `escrow-list` shows it: amounts in units, the lock as a lock file holds it, and
/// what an arbiter does not see as null.
fn escrows(view: &Ledger) -> Zeroizing<String> {
    let shown = |number: Option<u64>| number.map_or_else(|| "null".to_owned(), |number| number.to_string());
    let each: Vec<String> = view
        .escrows()
        .iter()
        .map(|held| {
            let role = match held.role {
                wallet::escrow::Role::Buyer => "buyer",
                wallet::escrow::Role::Seller => "seller",
                wallet::escrow::Role::Arbiter => "arbiter",
            };
            format!(
                r#"{{"place":{},"role":"{role}","amount":{},"lock":{},"return_height":{},"released":{}}}"#,
                held.place,
                shown(held.value),
                quote(&wallet::lock_text(crate::swap::kind(held.with), &held.lock)),
                shown(held.height),
                held.released
            )
        })
        .collect();
    Zeroizing::new(format!(r#"{{"escrows":[{}]}}"#, each.join(",")))
}

/// The wallet's tokens and objects, and those it offers, as `items` shows them, all or those of one `issuer`: of each
/// `count` from `from` on, the newest first.
fn items(view: &Ledger, (from, count): (u64, u64), issuer: Option<keys::TAddr>) -> Zeroizing<String> {
    let [from, count] = [from, count].map(|n| usize::try_from(n).unwrap_or(usize::MAX));
    let since: BTreeMap<Digest, u64> = view.history.iter().map(|told| (told.tx, told.height)).collect();
    let lies = |coin: &wallet::Public| {
        let height = since.get(&coin.tx).map_or("null".into(), u64::to_string);
        format!(r#""height":{height},"waits":{}"#, !view.unsent(&coin.mark()))
    };
    let of = |asset: &tx::Asset| issuer.is_none_or(|issuer| issuer == *wallet::told::issuer(asset));
    let held: Vec<_> = view.items.iter().rev().filter(|(_, asset)| of(asset)).collect();
    let open: Vec<_> = view.offers.iter().rev().filter(|lot| of(&lot.asset)).collect();
    let items = held.iter().skip(from).take(count).map(|(coin, asset)| {
        let at = view.payable(coin.address).map_or("null".into(), |at| quote(&wallet::t_text(&at)));
        format!(r#"{{{},"address":{at},{}}}"#, item(coin, asset), lies(coin))
    });
    let offers = open.iter().skip(from).take(count);
    let offers = offers.map(|lot| format!("{{{},{}}}", offered(lot), lies(&lot.coin)));
    let (items, offers) = (items.collect::<Vec<_>>().join(","), offers.collect::<Vec<_>>().join(","));
    let notes: Vec<_> = view.things().filter(|(_, form)| form.as_ref().map_or(issuer.is_none(), &of)).collect();
    let private = notes.iter().rev().skip(from).take(count).map(|(coin, form)| {
        let price = view.sales().find(|(sale, _)| sale.nullifier == coin.nullifier).map(|(_, price)| price);
        let price = price.map_or("null".into(), |price| price.to_string());
        let (amount, waits) = (coin.note.thing.amount, !view.unsent(&coin.nullifier));
        let much =
            if let Some(tx::Asset::Token(token, _)) = form { placed(amount, token.places) } else { amount.to_string() };
        let what = form.as_ref().map_or_else(String::new, |form| format!(",{}", thing(form)));
        let (place, coins, height) = (coin.position, coin.note.value, coin.height);
        format!(
            r#"{{"place":{place},"coins":{coins},"much":{},"price":{price},"height":{height},"waits":{waits}{what}}}"#,
            quote(&much)
        )
    });
    let private = private.collect::<Vec<_>>().join(",");
    let (held, open, notes) = (held.len(), open.len(), notes.len());
    let of = format!(r#"{{"items":{held},"offers":{open},"private":{notes}}}"#);
    Zeroizing::new(format!(r#"{{"items":[{items}],"offers":[{offers}],"private":[{private}],"of":{of}}}"#))
}

/// The issuer a request for `items` names, if it does.
fn issuer(request: &Json) -> Result<Option<keys::TAddr>, Wrong> {
    let named = request.get("issuer");
    if named == &Json::Null {
        return Ok(None);
    }
    let issuer = named.text().and_then(|text| wallet::t_parse(text.trim()));
    issuer.map(Some).ok_or_else(|| wrong("address", "an issuer is a public address"))
}

/// The fields of what `asset` is, with the `coin` under it.
fn item(coin: &wallet::Public, asset: &tx::Asset) -> String {
    format!(r#""item":"{}","holds":{},{}"#, crate::items::code(coin), coin.value, thing(asset))
}

/// What `rule-read` answers of `text`, a rule or a contract.
fn ruled(text: &str) -> Answer {
    let contracted = wallet::ruled::Contracted::parse(text.trim());
    let contract = contracted.is_some();
    let rule = contracted.map_or_else(|| rule::text::Rule::read(text), |contracted| Ok(contracted.rule));
    let rule = rule.map_err(|why| wrong("rule", &why))?;
    let names = |names: &[(String, _)]| names.iter().map(|(name, _)| quote(name)).collect::<Vec<_>>().join(",");
    let (state, told) = (names(&rule.state), names(&rule.told));
    let text = quote(&rule.text);
    Ok(Zeroizing::new(format!(r#"{{"rule":{text},"state":[{state}],"told":[{told}],"contract":{contract}}}"#)))
}

/// What lies beside the coins of a note, as `items` tells a thing.
fn beside(view: &Ledger, thing_: &note::Thing) -> String {
    if thing_.amount == 0 {
        return "null".into();
    }
    format!("{{{}}}", crate::rules::beside(view, thing_).map_or_else(String::new, |asset| thing(&asset)))
}

/// What a contract holds: its state by name, the coins and the thing beside them.
fn holds(view: &Ledger, contracted: &Contracted, state: &rule::State, (coins, its): (u64, &note::Thing)) -> String {
    let words = crate::rules::told(contracted, state)
        .map(|(name, value, own)| format!(r#"{{"name":{},"value":{},"own":{own}}}"#, quote(name), quote(&value)));
    let words = words.collect::<Vec<_>>().join(",");
    format!(r#""state":[{words}],"coins":{coins},"thing":{}"#, beside(view, its))
}

/// The private contracts the wallet follows, and what was paid into one and comes back to it.
fn contracts(view: &Ledger) -> Zeroizing<String> {
    let waits = |coin: &wallet::Owned| !view.unsent(&coin.nullifier);
    let each = (1..).zip(&view.contracts).map(|(number, contracted): (u32, _)| {
        let held = contracted.held.iter().map(|(state, (coin, _))| {
            let its = holds(view, contracted, state, (coin.note.value, &coin.note.thing));
            let (paid_in, own) = (contracted.paid_in.contains(&coin.nullifier), crate::rules::own(view, coin));
            let back = format!(r#"{{"height":{},"own":{own}}}"#, crate::rules::back(coin));
            format!(r#"{{{its},"back":{back},"paid_in":{paid_in},"waits":{}}}"#, waits(coin))
        });
        let held = held.collect::<Vec<_>>().join(",");
        let (text, own) = (quote(&contracted.rule.text), quote(&crate::rules::worded(&contracted.own)));
        format!(r#"{{"number":{number},"rule":{text},"own":{own},"holds":[{held}]}}"#)
    });
    let backs = view.backs.iter().map(|(coin, _)| {
        let (its, height) = (beside(view, &coin.note.thing), crate::rules::back(coin));
        let (place, coins, waits) = (coin.position, coin.note.value, waits(coin));
        format!(r#"{{"place":{place},"coins":{coins},"thing":{its},"height":{height},"waits":{waits}}}"#)
    });
    let (each, backs) = (each.collect::<Vec<_>>().join(","), backs.collect::<Vec<_>>().join(","));
    Zeroizing::new(format!(r#"{{"contracts":[{each}],"backs":[{backs}]}}"#))
}

/// What a payment into a private contract, or a call of one, would do, by the view.
fn rule_asked(view: &Ledger, reader: &Reader, request: &Json) -> Answer {
    let call = request.get("for").text().filter(|call| ["rule-pay", "rule-call"].contains(call));
    let (command, rest) = order(view, call.ok_or_else(|| wrong("call", "for is rule-pay or rule-call"))?, request)?;
    let rest: Vec<&str> = rest.iter().map(String::as_str).collect();
    let person = home(reader).ok_or_else(|| wrong("node", "the chain is not read yet"))?;
    let asked = crate::rules::asked(command, &rest, None, &person, view).map_err(|e| refused(&e))?;
    let (contracted, calling, needs) = asked;
    let needs = needs.iter().map(|(says, holds)| format!(r#"{{"says":{},"holds":{holds}}}"#, quote(says)));
    let needs = needs.collect::<Vec<_>>().join(",");
    let then = calling.next[0].map_or("null".into(), |goes| {
        let its = note::Thing { amount: goes.amount, asset: calling.asset() };
        format!("{{{}}}", holds(view, contracted, &goes.state, (goes.value, &its)))
    });
    Ok(Zeroizing::new(format!(r#"{{"fee":{},"needs":[{needs}],"then":{then}}}"#, calling.fee)))
}

/// The words of `rule-pay` or `rule-call` after the command, as `request` has them.
fn calling_rule(pays: bool, request: &Json) -> Result<Vec<String>, Wrong> {
    let number = |key: &str, why| request.get(key).number().ok_or_else(|| wrong("amount", why));
    let much = |of: &Json| of.get("much").text().map(str::to_owned);
    let mut words = vec![number("number", "a contract's number as rule-list gives it")?.to_string()];
    if pays {
        words.push(wallet::coins(number("coins", "a whole number of units")?));
        words.push(number("height", "the block it comes back from")?.to_string());
    }
    if let Some(stays) = request.get("stays").number() {
        words.push(format!("stays={}", wallet::coins(stays)));
    }
    if let Some(holds) = request.get("holds").text() {
        words.push(format!("amount={holds}"));
    }
    if let Some(place) = request.get("item").number() {
        words.push(format!("item={place}{}", much(request).map_or_else(String::new, |much| format!(":{much}"))));
    }
    if let to @ Json::Object(_) = request.get("to") {
        let address = to.get("address").text().map(str::trim).filter(|to| wallet::parse(to).is_some());
        let address = address.ok_or_else(|| wrong("address", "a contract pays a private address"))?;
        words.push(format!("to={address}:{}", wallet::coins(to.get("coins").number().unwrap_or(0))));
        words.extend(much(to).map(|much| format!("gives={much}")));
    }
    for (key, before) in [("set", "after"), ("tell", "told")] {
        let Json::Object(given) = request.get(key) else { continue };
        for (name, value) in given {
            let value = value.text().map(str::to_owned).or(value.number().map(|value| value.to_string()));
            let value = value.ok_or_else(|| wrong("rule", "a word is a number, a name in hex or me"))?;
            words.push(format!("{before}.{name}={value}"));
        }
    }
    words.extend((request.get("ends") == &Json::Bool(true)).then(|| "ends".to_owned()));
    Ok(words)
}

/// The call to a full contract that `request` names.
fn calling(view: &Ledger, request: &Json) -> Result<Calling, Wrong> {
    let to = request.get("contract").text().and_then(tx::address::t_parse);
    let to = tx::To::At(to.ok_or_else(|| wrong("address", "a contract is a public address"))?);
    let words = login::bytes(request.get("words").text().unwrap_or_default());
    let words = words.ok_or_else(|| wrong("call", "a call's words are bytes in hex"))?;
    let gives = if let Json::List(gives) = request.get("gives") { &gives[..] } else { &[] };
    let part = |give: &Json| {
        let code = give.get("item").text().ok_or_else(|| wrong("item", "an item's code as items gives it"))?;
        let part = give.get("amount").text().map_or_else(|| code.to_owned(), |amount| format!("{code}={amount}"));
        crate::contracts::part(view, &part).map_err(|_| wrong("item", "no such item, or not so much of it"))
    };
    let (from, gives) = gives.iter().map(part).collect::<Result<_, _>>()?;
    Ok(Calling { by: 0, to, words, coins: request.get("coins").number().unwrap_or(0), gives, from, payer: None })
}

/// A call to a full contract tried and not signed yet.
struct Called {
    /// The number it waits under, which no other call of this program has.
    number: u64,
    ready: Ready,
    /// The request of the site that asks for it, if one does, and where on the web the answer goes.
    site: Option<(login::Request, String)>,
}

/// What a call does, as `contract-ask` answers it, and what site `asked` for it.
fn called(number: u64, ready: &Ready, asked: Option<&login::Request>) -> Zeroizing<String> {
    let Some(full) = &ready.tx.full else { return Zeroizing::new("null".into()) };
    let list = |things: &mut dyn Iterator<Item = &tx::Asset>| {
        things.map(|asset| format!("{{{}}}", thing(asset))).collect::<Vec<_>>().join(",")
    };
    let (gives, least) = (list(&mut full.gives.iter()), list(&mut full.least.1.iter()));
    // What leaves for another address is shown as well: a contract may pay out what it holds for whoever calls it.
    let others = ready.done.outs.iter().filter(|out| out.to != full.back).map(|out| {
        let (to, things) = (quote(&wallet::t_text(&out.to)), list(&mut out.carries.iter()));
        format!(r#"{{"to":{to},"coins":{},"things":[{things}]}}"#, out.coins)
    });
    let others = others.collect::<Vec<_>>().join(",");
    let head = asked.map_or_else(String::new, |asked| {
        let (site, address) = (quote(&asked.site), shown(&wallet::t_text(&asked.address)));
        let (pays, calls) = (!ready.tx.t_inputs.is_empty(), ready.theirs);
        format!(
            r#""site":{site},"ends":{},"address":{address},"site_pays":{pays},"site_calls":{calls},"#,
            asked.expires
        )
    });
    Zeroizing::new(format!(
        r#"{{"asked":{number},{head}"contract":{},"coins":{},"lays":{},"fee":{},"gives":[{gives}],"least":{{"coins":{},"things":[{least}]}},"beside":[{}],"others":[{others}]}}"#,
        quote(&wallet::t_text(&ready.at)),
        full.coins,
        full.lays,
        ready.tx.fee,
        full.least.0,
        list(&mut ready.beside()),
    ))
}

/// The fields of what `asset` is.
fn thing(asset: &tx::Asset) -> String {
    let hex = |bytes: &[u8]| quote(&rpc::hex(bytes));
    let (issuer, marks, what) = match asset {
        tx::Asset::Token(token, amount) => {
            let (name, amount) = (quote(&crate::draft::name(token)), quote(&placed(*amount, token.places)));
            let token_ = format!(r#""token":{{"name":{name},"amount":{amount}}},"object":null,"nft":null"#);
            (token.issuer, token.marks, token_)
        }
        tx::Asset::Object { issuer, marks, data } => {
            let nft = nft::Form::read(data).map_or("null".into(), |(form, _)| {
                let (kind, number, card, from) = (form.kind, form.number, hex(&form.card), quote(&form.from));
                format!(r#"{{"kind":{kind},"number":{number},"card":{card},"from":{from}}}"#)
            });
            (*issuer, *marks, format!(r#""token":null,"object":{},"nft":{nft}"#, hex(data)))
        }
    };
    let (issuer, marks) = (quote(&wallet::t_text(&issuer)), quote(marked(marks).trim_matches([' ', '(', ')'])));
    format!(r#""issuer":{issuer},"marks":{marks},{what}"#)
}

/// The fields of an offer: what is offered, and what it asks.
fn offered(lot: &Lot) -> String {
    let (what, price, text) = (item(&lot.coin, &lot.asset), lot.offer.price, quote(&lot.text()));
    let seller = quote(&wallet::t_text(&lot.offer.seller));
    let buyer = lot.offer.buyer.map_or("null".into(), |buyer| quote(&wallet::t_text(&buyer)));
    format!(r#"{what},"price":{price},"seller":{seller},"buyer":{buyer},"offer":{text}"#)
}

/// What a private offer says it sells, and for how much.
fn read(offer: &wallet::sale::Offer) -> Zeroizing<String> {
    let (price, coins, what) = (offer.price, offer.value, thing(&offer.asset));
    Zeroizing::new(format!(r#"{{"price":{price},"coins":{coins},{what}}}"#))
}

/// The text of the private offer of what is for sale at the place a request names, and how many blocks until it is good
/// for as long as the item is there.
fn to_hand_on(view: &Ledger, request: &Json) -> Answer {
    let offer = request.get("place").number().and_then(|place| view.offer_of(place));
    let (offer, lacks) = offer.ok_or_else(|| wrong("item", "nothing for sale at that place, or not known yet"))?;
    Ok(Zeroizing::new(format!(r#"{{"offer":{},"lacks":{lacks}}}"#, quote(&offer.text()))))
}

/// The private offer whose text a request brings.
fn for_sale(request: &Json) -> Result<wallet::sale::Offer, Wrong> {
    let offer = request.get("offer").text().and_then(|text| wallet::sale::Offer::parse(text.trim()));
    offer.ok_or_else(|| wrong("offer", "no offer of this network, or not whole"))
}

/// The offer whose text a request brings.
fn lot(request: &Json) -> Result<Lot, Wrong> {
    let lot = request.get("offer").text().and_then(Lot::parse);
    lot.ok_or_else(|| wrong("offer", "the offer cannot be read: it is of another network, or not whole"))
}

/// The answer to a payment, `went` whether it left: a payment too large for one transaction goes in several, `txids`
/// the ID of each, `txid` the first's. One stopped part way answers those sent, which stand, with `left`, the units
/// not paid, and `why`: the rest is what to pay again, not the whole. `waits` is there if the part that failed may have
/// left: its units, in neither. If that was the first part, `txids` is empty and `txid` is null.
fn answered(sent: io::Result<Vec<Digest>>, went: bool) -> Answer {
    let (ids, partly) = match sent {
        Ok(ids) => (ids, String::new()),
        Err(e) => match e.get_ref().and_then(|inner| inner.downcast_ref::<crate::Partly>()) {
            Some(partly) => {
                let waits = if partly.waits > 0 { format!(r#","waits":{}"#, partly.waits) } else { String::new() };
                (partly.ids.clone(), format!(r#","left":{}{waits},"why":{}"#, partly.left, quote(&partly.why)))
            }
            None => return Err(ended(&e, went)),
        },
    };
    let ids: Vec<String> = ids.iter().map(|id| quote(&rpc::hex(id))).collect();
    let first = ids.first().map(String::as_str).or((!partly.is_empty()).then_some("null"));
    let first = first.ok_or_else(|| wrong("amount", "nothing to pay"))?;
    Ok(Zeroizing::new(format!(r#"{{"txid":{first},"txids":[{}]{partly}}}"#, ids.join(","))))
}

/// The fees of the transactions a payment goes in, together, and how many they are.
fn fees<T, U>(parts: &[(T, u64, U)]) -> Option<(u64, usize)> {
    Some((parts.iter().try_fold(0u64, |sum, (_, fee, _)| sum.checked_add(*fee))?, parts.len()))
}

/// The wallet command a `send`, `move`, `relay-bond`, `relay-end` or escrow call is, and what follows it as the
/// command's own words would.
fn order(view: &Ledger, call: &str, request: &Json) -> Result<(&'static str, Vec<String>), Wrong> {
    let relay = || {
        let name = request.get("name").text().and_then(crate::release::name);
        name.map(|name| crate::release::hex(&name)).ok_or_else(|| wrong("name", "a relay's name is 64 hex digits"))
    };
    let private = |key| {
        let to = request.get(key).text().map(str::trim).filter(|to| wallet::parse(to).is_some());
        to.map(String::from).ok_or_else(|| wrong("address", "not a private address"))
    };
    let item = || {
        let item = request.get("item").text().map(str::to_owned);
        item.ok_or_else(|| wrong("item", "an item's code as items gives it"))
    };
    let open = |key| {
        let to = request.get(key).text().map(str::trim).filter(|to| public(to));
        to.map(String::from).ok_or_else(|| wrong("address", "a token or an object goes to a public address"))
    };
    match call {
        "item-shield" => return Ok(("item-shield", vec![item()?])),
        "item-pay" => return Ok(("item-pay", passed(request, Some(private("to")?))?)),
        "item-unshield" => return Ok(("item-unshield", passed(request, Some(open("to")?))?)),
        "sale-make" => {
            let price = request.get("price").number().filter(|price| *price > 0);
            let price = price.ok_or_else(|| wrong("amount", "a price is a whole number of units above 0"))?;
            return Ok(("sale-make", passed(request, Some(wallet::coins(price)))?));
        }
        "sale-buy" => return Ok(("sale-buy", vec![for_sale(request)?.text()])),
        "sale-cancel" => return Ok(("sale-cancel", passed(request, None)?)),
        "item-give" => return Ok(("item-give", vec![item()?, open("to")?])),
        "offer-make" => {
            let price = request.get("price").number().filter(|price| *price >= tx::LEAST);
            let price = price.ok_or_else(|| wrong("amount", &format!("a price is {} units at least", tx::LEAST)))?;
            let buyer = if request.get("buyer") == &Json::Null { None } else { Some(open("buyer")?) };
            let rest = [item()?, wallet::coins(price), "-".into()];
            return Ok(("offer-make", rest.into_iter().chain(buyer).collect()));
        }
        "offer-buy" => return Ok(("offer-buy", vec![lot(request)?.text()])),
        "offer-cancel" => return Ok(("offer-cancel", vec![item()?])),
        "relay-end" => return Ok(("relay-end", vec![relay()?])),
        "rule-pay" => return Ok(("rule-pay", calling_rule(true, request)?)),
        "rule-call" => return Ok(("rule-call", calling_rule(false, request)?)),
        "rule-back" => return Ok(("rule-back", vec![place(request)?])),
        "escrow-release" => return Ok(("escrow-release", vec![place(request)?, private("to")?])),
        "escrow-claim" => return Ok(("escrow-claim", vec![place(request)?])),
        "escrow-refund" => return Ok(("escrow-refund", vec![place(request)?])),
        "cancel" => {
            let id = request.get("payment").text().map(str::to_owned);
            return Ok(("cancel", vec![id.ok_or_else(|| wrong("payment", "a payment's id as activity gives it"))?]));
        }
        _ => {}
    }
    if let ("send", Json::List(people)) = (call, request.get("people")) {
        let from_public = request.get("from").text() == Some("public");
        return Ok((if from_public { "shield-to" } else { "pay" }, several(people)?.concat()));
    }
    let amount = request.get("amount").number().filter(|amount| *amount > 0);
    let coins = wallet::coins(amount.ok_or_else(|| wrong("amount", "a whole number of units above 0"))?);
    match (call, request.get("direction").text()) {
        ("relay-bond", _) => {
            let word = request.get("word").text().map(str::trim).filter(|word| wallet::claim_parse(word).is_some());
            let word = word.ok_or_else(|| wrong("word", "not what node --word prints"))?;
            Ok(("relay-bond", vec![word.into(), coins]))
        }
        ("escrow-pay", _) => {
            let blocks = request.get("blocks").number().filter(|blocks| *blocks > 0);
            let blocks = blocks.ok_or_else(|| wrong("blocks", "a whole number of blocks above 0"))?;
            let memo = request.get("memo").text().unwrap_or_default();
            if memo.len() > note::MEMO {
                return Err(wrong("memo", &format!("a memo is {} bytes at most", note::MEMO)));
            }
            let (to, arbiter) = (private("to")?, private("arbiter")?);
            Ok(("escrow-pay", vec![to, coins, arbiter, blocks.to_string(), memo.into()]))
        }
        ("send", _) => {
            let to = request.get("to").text().map(str::trim).ok_or_else(|| wrong("address", "no address"))?;
            let from_public = request.get("from").text() == Some("public");
            if public(to) {
                return Ok((if from_public { "pay-public" } else { "unshield" }, vec![to.into(), coins]));
            }
            Ok((if from_public { "shield-to" } else { "pay" }, payee(request)?.to_vec()))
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

/// The place of a note, as a command takes it.
fn place(request: &Json) -> Result<String, Wrong> {
    let place = request.get("place").number().map(|place| place.to_string());
    place.ok_or_else(|| wrong("place", "a place as the list it is in gives it"))
}

/// What a note holds at a place, or so much of it, and to whom it goes or for what.
fn passed(request: &Json, to: Option<String>) -> Result<Vec<String>, Wrong> {
    let much = request.get("much").text().map(str::to_owned);
    let memo = request.get("memo").text().filter(|memo| !memo.is_empty()).map(str::to_owned);
    if memo.is_some() && much.is_none() {
        return Err(wrong("amount", "with a memo, how much of it goes too"));
    }
    Ok([Some(place(request)?), to, much, memo].into_iter().flatten().collect())
}

/// One paid privately, as the command's own words name it: the address, the amount in coins and the memo.
fn payee(request: &Json) -> Result<[String; 3], Wrong> {
    let to = request.get("to").text().map(str::trim).filter(|to| wallet::parse(to).is_some());
    let to = to.ok_or_else(|| wrong("address", "not a private address"))?;
    let amount = request.get("amount").number().filter(|amount| *amount > 0);
    let amount = amount.ok_or_else(|| wrong("amount", "a whole number of units above 0"))?;
    let memo = request.get("memo").text().unwrap_or_default();
    if memo.len() > note::MEMO {
        return Err(wrong("memo", &format!("a memo is {} bytes at most", note::MEMO)));
    }
    Ok([to.into(), wallet::coins(amount), memo.into()])
}

/// Each of `people` paid by one `send`; what is wrong with one says which, counted from 1.
fn several(people: &[Json]) -> Result<Vec<[String; 3]>, Wrong> {
    if people.is_empty() {
        return Err(wrong("people", "nobody to pay"));
    }
    let one = |(at, one)| payee(one).map_err(|(code, why)| (code, format!("payee {at}: {why}")));
    (1..).zip(people).map(one).collect()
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
        () if why.starts_with("a bond is") || why.starts_with("a public payment is") => "amount",
        () if why.starts_with("relays") => "relays",
        () if [
            "no one item",
            "the item is in",
            "a token its issuer can freeze",
            "no note",
            "its issuer keeps",
            "not an amount",
        ]
        .iter()
        .any(|no| why.starts_with(no)) =>
        {
            "item"
        }
        () if ["the offer is gone", "the chain holds no such note"].iter().any(|no| why.starts_with(no)) => "gone",
        () if why.starts_with("the offer") => "offer",
        () if why.starts_with("there is no contract") => "contract",
        () if ["the contract says no", "the call comes to more", "no transaction may"]
            .iter()
            .any(|no| why.starts_with(no)) =>
        {
            "refuses"
        }
        () if [
            "the rule",
            "the contract holds nothing",
            "a call of it",
            "say what",
            "it comes back",
            "the block it",
        ]
        .iter()
        .any(|no| why.starts_with(no)) =>
        {
            "rule"
        }
        () if why.starts_with("no contract") => "number",
        () if why.starts_with("the site pays") => "payer",
        () if why.starts_with("the site's call keeps") => "keeps",
        () if why.starts_with("this network's blocks") => "call",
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

/// Says on standard error that `what` failed and the kind of `e`. Never its text: that may hold an amount or an address,
/// and an app keeps these lines unsealed.
fn log(what: &str, e: &io::Error) {
    eprintln!("{what}: {}", e.kind());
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

/// The state the app is told where a reading ended with `e`: the node is still catching up to where this wallet read,
/// the wallet was away for too long, or no node gave a chain.
fn stopped(e: &io::Error) -> &'static str {
    match e.kind() {
        ErrorKind::WouldBlock => "behind",
        _ if e.to_string() == wallet::AWAY => "too_old",
        _ => "unreachable",
    }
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
    use wallet::Viewer;
    use wallet::told::Did;

    /// The link to a node that takes it and says nothing.
    fn silent() -> Node<TcpStream> {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let at = listener.local_addr().unwrap();
        let other = std::thread::spawn(move || {
            link::accept(&mut listener.accept().unwrap().0, [3; 32]).unwrap();
        });
        let node = Node::connect(TcpStream::connect(at).unwrap(), [5; 64]).unwrap();
        other.join().unwrap();
        node
    }

    /// A stream's own file writes to it at once, and the stream is still open once that file is closed.
    #[test]
    fn a_stream_as_a_file_of_its_own_writes_to_the_same_and_leaves_it_open() {
        let path = std::env::temp_dir().join(format!("coin-serve-own-{}", std::process::id()));
        let mut stream = std::fs::File::create(&path).unwrap();
        own(&stream).unwrap().write_all(b"a line, ").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"a line, ");
        stream.write_all(b"and one more").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"a line, and one more");
        drop(stream);
        std::fs::remove_file(path).unwrap();
    }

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
            leave: Mutex::new(None),
            call: Mutex::new(None),
            link: Mutex::new(None),
            listening: std::sync::atomic::AtomicBool::new(false),
            reading: std::sync::atomic::AtomicBool::new(false),
            done: std::sync::atomic::AtomicBool::new(false),
        }
    }

    /// The view keys of a wallet whose store is nowhere.
    fn reader() -> Reader {
        Reader::new(&[7; 32], &std::env::temp_dir().join("coin-serve-no-store"))
    }

    /// Whatever a node says, a wallet that reached none was not away for too long.
    #[test]
    fn a_reading_that_failed_is_told_the_app_as_what_it_was() {
        let of = |e| stopped(&e);
        assert_eq!(of(io::Error::other(wallet::AWAY)), "too_old");
        assert_eq!(of(io::Error::new(ErrorKind::WouldBlock, "every node is behind this wallet")), "behind");
        assert_eq!(of(io::Error::other("no node gave a chain")), "unreachable");
        let store = std::env::temp_dir().join("coin-serve-nowhere");
        let failed = chain(&reader(), &store, "127.0.0.1:1", &[], false).err().unwrap();
        assert_eq!(stopped(&failed), "unreachable");
    }

    fn asked(service: &Service, text: &str) -> Result<String, &'static str> {
        let request = rpc::parse(text).expect("a request");
        service.answered(1, &request).map(|ok| ok.to_string()).map_err(|(code, _)| code)
    }

    #[test]
    fn the_stores_balance_answers_at_once_marked_reading() {
        let folder = crate::tests::folder("coin-serve-kept");
        let store = folder.join("store");
        let seed = [4; 32];
        let mut view = Ledger::new(Viewer::new(&seed, ADDRESSES));
        view.end.height = 42;
        view.items = vec![(wallet::Public { tx: [2; 64], index: 0, address: 0, value: 10_000 }, boat())];
        std::fs::write(
            &store,
            wallet::store(&Reader::new(&seed, &store).key, wallet::Kept::View, &view.encode(), [1; 12]),
        )
        .unwrap();
        let service = service(&store);
        let words = wallet::words(&seed);
        asked(&service, &format!(r#"{{"call":"restore","words":"{}","passphrase":"one"}}"#, *words)).unwrap();
        let balance = rpc::parse(&asked(&service, r#"{"call":"balance"}"#).unwrap()).unwrap();
        assert_eq!(balance.get("height").number(), Some(42));
        assert!(asked(&service, r#"{"call":"balance"}"#).unwrap().ends_with(r#""reading":true}"#));
        let held = |issuer: &str| {
            let items = asked(&service, &format!(r#"{{"call":"items"{issuer}}}"#))?;
            Ok(rpc::parse(&items).unwrap().get("of").get("items").number().unwrap())
        };
        let of = |issuer: u8| held(&format!(r#","issuer":"{}""#, wallet::t_text(&[issuer; keys::T_ADDR])));
        assert_eq!((held(""), of(8), of(9)), (Ok(1), Ok(1), Ok(0)), "all, or one issuer's");
        assert_eq!((held(r#","issuer":"here""#), held(r#","issuer":8"#)), (Err("address"), Err("address")));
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
        std::fs::write(&store, wallet::store(&reader.key, wallet::Kept::View, &view.encode(), [2; 12])).unwrap();
        assert!(
            kept(&reader, &store, "127.0.0.1:1", None).is_err(),
            "block 60 is: the node is asked, and is not there"
        );
        std::fs::remove_dir_all(&folder).unwrap();
    }

    #[test]
    fn a_payment_in_the_open_goes_from_a_fresh_following_once_with_what_the_store_says_was_sent() {
        use crate::draft::tests::{drafted, input, leave};
        let folder = crate::tests::folder("coin-serve-ready");
        let store = folder.join("store");
        let reader = Arc::new(Reader::new(&[6; 32], &store));
        let mut view = Ledger::new(Viewer::new(&[6; 32], ADDRESSES));
        view.end.height = 42;
        let sent = Sent { key: [1; 64], at: 41, pool: None, ends: None, aged: None, id: None, spends: vec![[1; 64]] };
        // Another program paid from this store since the following.
        let mut stored = Ledger::decode(reader.viewer.clone(), &view.encode()).unwrap();
        stored.sent.push(sent);
        std::fs::write(&store, wallet::store(&reader.key, wallet::Kept::View, &stored.encode(), [1; 12])).unwrap();
        let service = service(&store);
        let open = |read, ended| Open {
            reader: Arc::clone(&reader),
            view: Ledger::decode(reader.viewer.clone(), &view.encode()),
            early: None,
            last: None,
            written: None,
            read,
            went: true,
            moved: false,
            ready: Some((ended, silent())),
        };
        let now = Instant::now();
        *held(&service.open) = Some(open(true, now));
        let (paid_from, _, saved) = service.ready(&reader).expect("a following that just ended");
        assert_eq!((paid_from.end.height, paid_from.sent.len()), (42, 1), "its view, and what was sent since");
        assert!(saved.is_some());
        assert!(service.ready(&reader).is_none(), "a link serves one payment");
        let mut leave = leave(drafted(vec![input([2; 64], None)], ([9; keys::T_ADDR], 9_000, None), None));
        leave.ends = u64::MAX;
        *held(&service.leave) = Some(leave);
        *held(&service.open) = Some(open(true, Instant::now()));
        assert_eq!(service.ready(&reader).unwrap().0.sent.len(), 2, "with the transaction a site may still bring");
        let stale = now.checked_sub(FRESH).unwrap();
        *held(&service.open) = Some(open(true, stale));
        assert!(service.ready(&reader).is_none(), "a following that ended too long ago is not paid from");
        *held(&service.open) = Some(open(false, now));
        assert!(service.ready(&reader).is_none(), "nor is the store's view before a following ends");
        std::fs::remove_dir_all(&folder).unwrap();
    }

    #[test]
    fn a_payment_sent_while_a_following_asks_the_node_stays_in_the_list_and_the_view() {
        let folder = crate::tests::folder("coin-serve-meanwhile");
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
                key: [0; keys::T_KEY].into(),
                other: [0; keys::T_ADDR],
                signature: [0; keys::T_SIGNATURE].into(),
                locked: None,
                fallback: None,
                multi: None,
                unsigned: None,
            }],
            t_outputs: vec![],
            fee: 1_000,
            proof: vec![],
            bond: None,
            carried: vec![],
            calls: vec![],
            full: None,
            seals: vec![],
        };
        // The following took its view, then a payment from a fresh view was kept in the store and the list.
        let mut view = Ledger::new(Viewer::new(&[7; 32], ADDRESSES));
        view.end.height = 42;
        let mut stored = Ledger::decode(reader.viewer.clone(), &view.encode()).unwrap();
        stored.sent.push(Sent { key: tx.id(), at: 42, pool: None, ends: None, aged: None, id: None, spends: vec![] });
        std::fs::write(&store, wallet::store(&reader.key, wallet::Kept::View, &stored.encode(), [1; 12])).unwrap();
        assert!(tx::Tx::decode(&tx.encode()).is_some(), "a payment as the list keeps it");
        crate::keep(&reader.key, &store, &[tx.encode()]).unwrap();
        service(&store).sent_again(&reader, &mut view, &mut silent());
        assert!(view.sent.iter().any(|sent| sent.key == tx.id()), "the view the following puts up shows it");
        assert_eq!(crate::unmined(&reader.key, &store), [tx.encode()], "and the list to send again keeps it");
        std::fs::remove_dir_all(&folder).unwrap();
    }

    #[test]
    fn an_unlock_shows_where_the_wallet_last_read_until_it_reads_again() {
        let folder = crate::tests::folder("coin-serve-last");
        let store = folder.join("store");
        let reader = Reader::new(&[4; 32], &store);
        let at = |height, kind| {
            let mut view = Ledger::new(Viewer::new(&[4; 32], ADDRESSES));
            view.end.height = height;
            wallet::store(&reader.key, kind, &view.encode(), [1; 12])
        };
        let service = service(&store);
        let shown = || service.shown(|view, _| Ok(view.end.height)).unwrap();
        std::fs::write(&store, at(60, wallet::Kept::View)).unwrap();
        std::fs::write(store.with_extension("last"), at(97, wallet::Kept::Shown)).unwrap();
        service.opened(&[4; 32]);
        assert_eq!(shown(), 97, "the last reading's figures, not the store's");
        assert!(service.viewed(|view, _| Ok(view.end.height == 60)).unwrap(), "a payment goes from the store's");
        held(&service.open).as_mut().unwrap().read = true;
        assert_eq!(shown(), 60, "once read, the view the reading left");
        // A lock writes that one, and one that read nothing writes none.
        let kept = || {
            let sealed = std::fs::read(store.with_extension("last")).unwrap();
            let bytes = wallet::stored(&reader.key, wallet::Kept::Shown, &sealed).unwrap();
            Ledger::decode(reader.viewer.clone(), &bytes).unwrap().end.height
        };
        assert!(kept() == 97 && service.shut() && kept() == 60);
        std::fs::write(store.with_extension("last"), at(97, wallet::Kept::Shown)).unwrap();
        service.opened(&[4; 32]);
        assert!(service.shut() && kept() == 97 && !service.shut());
        // One older than the store, as after the command-line wallet read on, is not shown.
        std::fs::write(store.with_extension("last"), at(40, wallet::Kept::Shown)).unwrap();
        service.opened(&[4; 32]);
        assert_eq!(shown(), 60);
        std::fs::remove_dir_all(&folder).unwrap();
    }

    /// A payment in parts that stopped: what may have left stands apart from what was not paid.
    #[test]
    fn a_payment_stopped_part_way_tells_what_waits_and_what_is_left() {
        let told = |sent: &[u8], waits| {
            let ids = sent.iter().map(|id| [*id; 64]).collect();
            let partly = crate::Partly { ids, count: 3, waits, left: 4, why: "why".into() };
            rpc::parse(&answered(Err(io::Error::other(partly)), true).unwrap()).unwrap()
        };
        let some = told(&[1, 2], 0);
        assert_eq!((some.get("left").number(), some.get("waits")), (Some(4), &Json::Null));
        assert_eq!(some.get("txid").text().map(str::len), Some(128));
        let none = told(&[], 7);
        assert_eq!((none.get("left").number(), none.get("waits").number()), (Some(4), Some(7)));
        assert_eq!((none.get("txid"), none.get("txids")), (&Json::Null, &Json::List(vec![])));
    }

    #[test]
    fn a_move_refused_before_it_left_is_not_the_unlocks_move_and_one_that_may_have_left_is() {
        let folder = crate::tests::folder("coin-serve-went");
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
            std::fs::write(&store, wallet::store(&reader.key, wallet::Kept::View, &view.encode(), [1; 12])).unwrap();
        };
        keep(&view);
        let service = service(&store);
        let shown = Ledger::decode(reader.viewer.clone(), &view.encode());
        *held(&service.open) = Some(Open {
            reader: Arc::clone(&reader),
            view: shown,
            early: None,
            last: None,
            written: None,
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
        let folder = crate::tests::folder("coin-serve-pass");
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
        std::fs::write(
            &store,
            wallet::store(&Reader::new(&seed, &store).key, wallet::Kept::View, &view.encode(), [1; 12]),
        )
        .unwrap();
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
        let folder = crate::tests::folder("coin-serve-login");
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
        assert_eq!(wallet::t_text(&answer.request.address), whole(&signed));
        assert_eq!(answer.request.address, keys::t_address(&keys::transparent(&[7; 32], index(&signed))));
        assert!(wallet::SITES.contains(&index(&signed)));
        assert!(asks(&there).unwrap().contains(&whole(&signed)), "shown the next time");

        // Looked for at once; and the store is read again for it, since these words may have been paid there before.
        let reader = Arc::clone(&held(&service.open).as_ref().unwrap().reader);
        assert_eq!(*held(&reader.sites), [(index(&signed), answer.request.address)]);
        assert!(reader.watch(&store).unwrap());
        site::looked(&reader.key, &store).unwrap();
        assert_eq!(index(&signs(&there, "one", "").unwrap()), index(&signed), "the same address again");
        assert!(!reader.watch(&store).unwrap(), "read once");

        // So it is in a wallet made here, whose words another device may have signed in with first.
        std::fs::write(wallet::birthday_file(&store), "300").unwrap();
        let other = signs(&link("https://other.example", now + 300), "one", "").unwrap();
        assert_ne!(whole(&other), whole(&signed), "another site's is another");
        assert!(reader.watch(&store).unwrap());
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
        let folder = crate::tests::folder("coin-serve-action");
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
            transaction: None,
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
            assert!(answer.ends_with(&format!(r#""says":[{says}],"tokens":[]}}"#)), "{answer}");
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
        let paid = login::Action { transaction: Some([7; 64]), ..boat.clone() };
        assert_eq!(asks(&link(own(7, 2), &paid, ends)), Err("locked"), "one with a transaction needs the chain");
        assert_eq!(signs(&link(own(7, 2), &paid, ends), "one"), Err("locked"));
        assert!(asks(&link(own(7, 2), &boat, now - 60)).is_ok(), "a clock a minute fast");
        assert_eq!(asks(&link(own(7, 2), &boat, now - 130)), Err("ended"));
        assert_eq!(asks(&sign_in), Err("link"), "no sign-in is an action");
        let call = format!(r#"{{"call":"login-ask","link":"{}"}}"#, link_of(own(7, 2)));
        assert_eq!(asked(&service, &call), Err("link"), "nor the other way");
        std::fs::remove_dir_all(&folder).unwrap();
    }

    /// A thing given by a transaction the site drafts and pays the fee of.
    #[test]
    fn a_transaction_is_signed_only_as_it_was_compared_and_shown() {
        use crate::draft::tests::{acts, drafted, input};
        let folder = crate::tests::folder("coin-serve-draft");
        let store = folder.join("store");
        let (service, now, site) = (service(&store), wallet::clock(), "https://play.example");
        let words = wallet::words(&[7; 32]);
        asked(&service, &format!(r#"{{"call":"restore","words":"{}","passphrase":"one"}}"#, *words)).unwrap();
        let (mine, theirs) = (keys::transparent(&[7; 32], 0), keys::transparent(&[8; 32], 0));
        let (address, to) = (keys::t_address(&mine), keys::t_address(&theirs));
        let request = |address, asks| login::Request {
            site: site.into(),
            address,
            nonce: [9; 32],
            // As late as a wallet takes one: making keys is slow in a test.
            issued: now + 60,
            expires: now + 180,
            asks,
        };
        let sign_in = request(address, login::Asks::SignIn("Sign in to Example".into())).link("/in");
        let call = |call: &str, link: &str, more: &str| {
            asked(&service, &format!(r#"{{"call":"{call}","link":"{link}","passphrase":"one"{more}}}"#))
        };
        call("login", &sign_in, r#","address":0"#).unwrap();

        let boat = tx::Asset::Object { issuer: to, marks: 0, data: [&[1][..], &412u64.to_le_bytes()].concat() };
        let mut view = Ledger::new(Viewer::new(&[7; 32], ADDRESSES));
        view.end.height = 41;
        view.t_addrs = vec![address, keys::t_address(&keys::transparent(&[7; 32], 1))];
        let coin = |tx: u8, value| wallet::Public { tx: [tx; 64], index: 0, address: 0, value };
        view.items = vec![(coin(2, 70_000), boat.clone())];
        held(&service.open).as_mut().unwrap().view = Some(view);

        let of = |[own, site]: [Option<keys::TAddr>; 2], value| {
            let spent = vec![input([2; 64], own), input([3; 64], site)];
            tx::Tx { not_before: 42, ..drafted(spent, (to, value, Some(boat.clone())), None) }
        };
        let drafted = |value| of([Some(address), Some(to)], value);
        let text = |tx| {
            let draft = login::Draft { tx, made: vec![], key: keys::public(&mine).0, other: keys::t_other(&mine) };
            format!(r#","draft":{}"#, quote(&draft.text()))
        };
        let id = drafted(70_000).id();
        let give = |address, what: &str| {
            let action = login::Action { what: Some(what.into()), ..acts(login::Kind::Give, id) };
            let action = login::Action { count: 1, offer: 0, to: Some(to), nlz: 0, fee: 0, ..action };
            request(address, login::Asks::Approve(Box::new(action))).link("/act")
        };
        let link = give(address, "boat");
        let from = format!(r#""draft":"{site}/act?draft={}"}}"#, "09".repeat(32));
        assert!(call("action-ask", &link, "").unwrap().ends_with(&from), "where the draft is");
        assert_eq!(call("action", &link, ""), Err("draft"), "nothing is signed without it");
        assert_eq!(call("action-ask", &give(to, "boat"), ""), Err("address"), "nor asked for by another's address");
        let good = text(drafted(70_000));
        let (whole, beside) = (wallet::t_text(&to), wallet::coins(70_000 - boat.deposit()));
        let says = format!(
            r#""says":["Give boat 412 to {whole}.","{beside} NLZ lies on it and goes with it."],"tokens":[]}}"#
        );
        assert_eq!(call("action-ask", &link, &good), Err("behind"), "a block the wallet has yet to read");
        held(&service.open).as_mut().unwrap().view.as_mut().unwrap().end.height = 42;
        let asks = call("action-ask", &link, &good).unwrap();
        assert!(asks.ends_with(&says), "{asks}");
        assert_eq!(call("action-ask", &link, &text(drafted(69_999))), Err("draft"), "another transaction");
        let waits = |at| {
            let waits = Sent::of(&tx::Tx { not_before: at, ..of([None, None], 9) }, at);
            held(&service.open).as_mut().unwrap().view.as_mut().unwrap().sent = vec![waits];
            // A word that was shown for it is not yet one signed for it.
            call("action-ask", &give(address, "sail"), &good).map(drop)
        };
        assert_eq!([waits(41), waits(40)], [Err("draft"), Ok(())], "in another action, which may never be mined");
        held(&service.open).as_mut().unwrap().view.as_mut().unwrap().sent.clear();
        assert_eq!(asked(&service, r#"{"call":"action-send","transaction":"00"}"#), Err("draft"), "none approved yet");

        call("action", &link, &good).unwrap();
        assert_eq!(asked(&service, r#"{"call":"action-send","transaction":"00"}"#), Err("draft"));
        assert!(held(&service.leave).is_none(), "a leave serves once");
        assert_eq!(call("action-ask", &give(address, "sail"), &good), Err("draft"), "which it signed for as a boat");
        let mut whole = of([None, None], 70_000);
        (whole.t_inputs[1].key, whole.t_inputs[1].other) = (keys::public(&theirs).0.into(), keys::t_other(&theirs));
        whole.t_inputs[1].signature = keys::t_sign(&theirs, &id, [5; 32]).into();
        let send = format!(r#"{{"call":"action-send","transaction":"{}"}}"#, login::hex(&whole.encode()));
        call("action", &link, &good).unwrap();
        ASKED.store(0, Ordering::Relaxed);
        assert_eq!(asked(&service, &send), Err("node"));
        assert_ne!(ASKED.load(Ordering::Relaxed), 0, "what it says at work is of this call");
        assert!(held(&service.leave).is_some(), "until a node can be reached");
        call("action", &link, &good).unwrap();
        let mut paying = held(&service.open).as_ref().unwrap().view.as_ref().unwrap().copied().unwrap();
        assert!(paying.unsent(&coin(2, 70_000).mark()));
        paying.sent.extend(service.awaited());
        assert!(!paying.unsent(&coin(2, 70_000).mark()), "it pays for no other while the site may bring it");
        // Its node names no relays. The store may list another that spends the same coin, and may not be written.
        let other = || Some(Sent::of(&tx::Tx { not_before: 40, ..of([None, None], 9) }, 40));
        unsent(&service, &whole, None, "relays");
        unsent(&service, &whole, other(), "relays");
        std::fs::create_dir(store.with_extension("new")).unwrap();
        unsent(&service, &whole, other(), "node");
        // An action approved keeps the site's word, which needs a disk that takes it.
        std::fs::remove_dir(store.with_extension("new")).unwrap();
        for _ in 0..2 {
            again(&service, &whole, &Sent::of(&drafted(70_000), 40));
            call("action", &link, &good).unwrap();
        }
        ends(&service, &|| drop(call("action", &link, &good).unwrap()));
        std::fs::remove_dir_all(&folder).unwrap();
    }

    /// The leave there is ends with its time, and one that `approve` gives when the wallet is locked.
    fn ends(service: &Service, approve: &dyn Fn()) {
        held(&service.leave).as_mut().unwrap().ends = 0;
        assert!(service.awaited().is_none(), "and may again once it cannot");
        assert_eq!(asked(service, r#"{"call":"action-send","transaction":"00"}"#), Err("draft"));
        approve();
        let sending = held(&service.leave).take().unwrap();
        approve();
        asked(service, r#"{"call":"lock"}"#).unwrap();
        assert!(held(&service.leave).is_none(), "and ends with the wallet locked");
        service.stays(sending);
        assert!(held(&service.leave).is_none(), "one that was being sent too");
    }

    /// Sends `whole` by the leave there is, with `other` listed as sent in the store: it goes nowhere, and the leave
    /// stays.
    fn unsent(service: &Service, whole: &tx::Tx, other: Option<Sent>, code: &str) {
        assert_eq!(sends(service, whole, other), code);
        assert_eq!(held(&service.open).as_ref().unwrap().view.as_ref().unwrap().paid.len(), 0, "listed as sent");
        assert!(held(&service.leave).is_some(), "{code}: until a relay takes it");
    }

    /// Sends `whole` once more after `first`, a sending that may have left: that one stays as it was, and may yet be mined.
    fn again(service: &Service, whole: &tx::Tx, first: &Sent) {
        assert_eq!(sends(service, whole, Some(first.clone())), "waits");
        let reader = Arc::clone(&held(&service.open).as_ref().unwrap().reader);
        let stored = std::fs::read(service.store).unwrap();
        let stored = wallet::stored(&reader.key, wallet::Kept::View, &stored).unwrap();
        let stored = Ledger::decode(reader.viewer.clone(), &stored).unwrap();
        assert_eq!((stored.sent, stored.paid.len()), (vec![first.clone()], 0));
        assert_eq!(crate::unmined(&reader.key, service.store).len(), 1, "sent again as one");
        assert!(held(&service.leave).is_none());
    }

    /// The error that sending `whole` ends with, by the leave there is and a node that names no relays, with `other`
    /// listed as sent in the store.
    fn sends(service: &Service, whole: &tx::Tx, other: Option<Sent>) -> &'static str {
        let reader = Arc::clone(&held(&service.open).as_ref().unwrap().reader);
        let mut view = held(&service.open).as_ref().unwrap().view.as_ref().unwrap().copied().unwrap();
        let saved = other.map(|sent| {
            view.sent = vec![sent];
            let sealed = wallet::store(&reader.key, wallet::Kept::View, &view.encode(), [1; 12]);
            std::fs::write(service.store, sealed).unwrap();
            view.encode()
        });
        let leave = held(&service.leave).take().unwrap();
        let (tx, paid) = leave.signed(&whole.encode()).unwrap();
        service.left(&reader, (view, silent(), saved), (tx, 0, paid), leave).unwrap_err().0
    }

    #[test]
    fn a_restore_without_a_birthday_leaves_none_from_a_wallet_before() {
        let folder = crate::tests::folder("coin-serve-born");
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
        let folder = crate::tests::folder("coin-serve-aside");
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
        let folder = crate::tests::folder("coin-serve");
        let store = folder.join("store");
        let service = service(&store);
        assert_eq!(asked(&service, r#"{"call":"unlock","passphrase":"one"}"#), Err("words"), "no words yet");
        assert_eq!(asked(&service, r#"{"call":"new","passphrase":"  "}"#), Err("passphrase"));
        let made = asked(&service, r#"{"call":"new","passphrase":"one"}"#).unwrap();
        let words = rpc::parse(&made).unwrap().get("words").text().unwrap().to_owned();
        let sealed = std::fs::read_to_string(folder.join("words")).unwrap();
        assert_eq!(
            wallet::unlock(sealed.trim(), "one").map(|seed| wallet::words(&seed).to_string()),
            Ok(words.clone())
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
                note: note::Note {
                    value: 1_000_000,
                    thing: note::Thing::NONE,
                    rho: [n; 64],
                    memo: [0; note::MEMO],
                    lock: None,
                },
                r: Zeroizing::new([0; 64]),
                cm2: [0; 64],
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
        let cancel = |view: &Ledger| {
            let listed = activity(view, None, (0, 1), &[], &[]);
            ["true", "false"].into_iter().find(|is| {
                listed.contains(&format!(
                    r#""state":"waiting","to":"{}","cancel":{is}"#,
                    wallet::t_text(&[0; keys::T_ADDR])
                ))
            })
        };
        assert_eq!(cancel(view), None, "just sent");
        view.end.height += wallet::AGAIN;
        assert_eq!(cancel(view), Some("true"));
        let request = format!(r#"{{"id":7,"call":"cancel","payment":"{}"}}"#, "09".repeat(64));
        let ordered = order(view, "cancel", &rpc::parse(&request).unwrap()).map_err(|(code, _)| code);
        assert_eq!(ordered, Ok(("cancel", vec!["09".repeat(64)])));
        assert_eq!(order(view, "cancel", &Json::Null).unwrap_err().0, "payment");
        view.sent.push(spends(10, view, 0));
        assert_eq!(cancel(view), Some("false"), "its cancel waits");
        // Once a block took the cancel; with no block that took either, as on another chain, it is dropped.
        let waiting = std::mem::take(&mut view.sent);
        for ended in [true, false] {
            view.paid[0].ended = ended;
            let listed = activity(view, None, (0, 1), &[], &[]);
            assert!(listed.contains(r#""state":"dropped""#) && listed.contains(r#","cancelled":true"#) == ended);
        }
        view.sent = waiting;
        view.sent.pop();
        view.end.height -= wallet::AGAIN;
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
            activity(view, None, (0, 10), by, &[]).contains(r#""signed":3,"relays":4,"confirmed":true"#)
        };
        assert!(says(&view, &by) && !says(&view, &[]));
        assert!(!says(&view, &[Arriving { sent: false, ..by[0] }]));
        view.paid[0].mined = Some(100);
        assert!(!says(&view, &by), "a block holds it");
        view.t_addrs = vec![[8; keys::T_ADDR]];
        view.moves = vec![wallet::Move { tx: [3; 64], index: 1, address: 0, value: 5, height: 60, spent: false }];
        view.received = vec![Received { position: 7, height: 50, value: 6, mined: false, memo: [0; note::MEMO] }];
        let history = activity(&view, None, (0, 10), &[], &[]);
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
            note: note::Note { value, thing: note::Thing::NONE, rho: [n; 64], memo: [0; note::MEMO], lock: None },
            r: Zeroizing::new([0; 64]),
            cm2: [0; 64],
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
        // Two kept with no ID, of one note since spent: which a block took is not known of the earlier.
        let of = |at| Paid::sent([62; 64], [3; 64], (1_000, 7, at), [0; note::MEMO]);
        (view.sent, view.paid) = (vec![], vec![of(40), of(50)]);
        let listed = activity(&view, None, (0, 9), &[], &[]);
        assert_eq!([r#""state":"dropped""#, r#""unsure":true"#].map(|of| listed.matches(of).count()), [2, 1]);
    }

    /// A rule read, a contract made of it and followed, paid into and called: what the app is told, and that the command
    /// it asks for makes that call.
    #[test]
    fn a_private_contract_is_shown_followed_and_called_as_its_rule_allows() {
        let folder = crate::tests::folder("coin-serve-rules");
        let (store, seed) = (folder.join("store"), [5; 32]);
        let service = service(&store);
        let rule = "# Whoever has the secret takes a part at a time.\n\nstate holder:4 to part\n\n\
            need taken = 1 and taken2 = 0 and goes_on2 = 0\nneed secret = before.holder\n\
            need out1.value + before.part >= in.value and after.part = before.part\n";
        let read = rpc::parse(&asked(&service, &format!(r#"{{"call":"rule-read","text":{}}}"#, quote(rule))).unwrap());
        let read = read.unwrap();
        let names = |of: &Json| if let Json::List(names) = of { names.len() } else { 0 };
        assert_eq!((read.get("rule").text(), names(read.get("state"))), (Some(rule), 3));
        assert_eq!((names(read.get("told")), read.get("contract")), (0, &Json::Bool(false)));
        assert_eq!(asked(&service, r#"{"call":"rule-read","text":"need nothing"}"#), Err("rule"));

        let mut view = Ledger::new(Viewer::new(&seed, ADDRESSES));
        view.end.height = 100;
        let text = crate::rules::new(&seed, &wallet::store_key(&seed), &store, &view, rule).unwrap();
        let reader = Reader::new(&seed, &store);
        let kept = || crate::rules::kept(&reader.key, &store).unwrap();
        assert!(!view.follows(&kept()));
        view = view.following(kept(), None);
        assert!(view.follows(&kept()) && view.end.height == 100);
        crate::rules::join(&seed, &reader.key, &store, &text).unwrap();
        assert_eq!(kept().len(), 1, "one followed is not followed twice");
        assert!(crate::rules::join(&seed, &reader.key, &store, rule).is_err(), "a rule is no contract");

        let note = |n: u8, value, lock| wallet::Owned {
            pool: 0,
            position: n.into(),
            height: 1,
            address: 0,
            owner: keys::address(&seed, 0).owner,
            note: note::Note { value, thing: note::Thing::NONE, rho: [n; 64], memo: [0; note::MEMO], lock },
            r: Zeroizing::new([0; 64]),
            cm2: [0; 64],
            nullifier: [n; 64],
            returned: false,
        };
        view.notes = vec![(note(1, money::COIN, None), [[0; 64]; tree::DEPTH])];
        let request = |text: &str| rpc::parse(text).unwrap();
        let asks = |view: &Ledger, text: &str| {
            rule_asked(view, &reader, &request(text)).map(|ok| request(&ok)).map_err(|(code, _)| code)
        };
        let pay =
            r#"{"for":"rule-pay","number":1,"coins":50000000,"height":300,"set":{"holder":"me","to":7,"part":100}}"#;
        let then = asks(&view, pay).unwrap();
        assert_eq!((names(then.get("needs")), then.get("then").get("coins").number()), (0, Some(50_000_000)));
        let Json::List(state) = then.get("then").get("state") else { panic!("its state") };
        assert_eq!((state[0].get("own"), state[1].get("value").text()), (&Json::Bool(true), Some("7")));
        assert_eq!(asks(&view, &pay.replace(r#""to":7,"#, "")), Err("rule"), "a word not said");
        assert_eq!(asks(&view, &pay.replace("300", "100")), Err("rule"), "a block that has been");
        assert_eq!(asks(&view, &pay.replace("50000000", "100000000")), Err("funds"));
        assert_eq!(asks(&view, r#"{"for":"rule-call","number":1}"#), Err("rule"), "it holds nothing");
        assert_eq!(asks(&view, r#"{"for":"rule-call","number":2}"#), Err("number"));

        let mut state = [0; rule::STATE];
        state[..4].copy_from_slice(&view.contracts[0].own[..4]);
        state[5] = 100;
        let back = note::Back { secret: [1; 32], height: 300, person: [2; 64] };
        let held = || (note(2, 50_000_000, Some(note::Terms::Rule(back.clone()))), [[0; 64]; tree::DEPTH]);
        view.contracts[0].held = vec![(state, held())];
        view.backs = vec![held()];
        let list = request(&contracts(&view));
        let Json::List(each) = list.get("contracts") else { panic!("a list") };
        let Json::List(holds) = each[0].get("holds") else { panic!("a list") };
        assert_eq!((each[0].get("number").number(), holds[0].get("coins").number()), (Some(1), Some(50_000_000)));
        assert_eq!((holds[0].get("thing"), holds[0].get("waits")), (&Json::Null, &Json::Bool(false)));
        let its = |view: &Ledger| {
            let list = request(&contracts(view));
            let Json::List(each) = list.get("contracts") else { panic!("a list") };
            let Json::List(holds) = each[0].get("holds") else { panic!("a list") };
            let (back, paid_in) = (holds[0].get("back"), holds[0].get("paid_in") == &Json::Bool(true));
            (back.get("height").number(), back.get("own") == &Json::Bool(true), paid_in)
        };
        assert_eq!(its(&view), (Some(300), true, false));
        view.contracts[0].paid_in = vec![[2; 64]];
        let backs = std::mem::take(&mut view.backs);
        assert_eq!(its(&view), (Some(300), false, true), "another's, paid in");
        view.backs = backs;
        let Json::List(backs) = list.get("backs") else { panic!("a list") };
        assert_eq!((backs[0].get("place").number(), backs[0].get("height").number()), (Some(2), Some(300)));

        let to = wallet::text(&keys::address(&[9; 32], 0));
        let call = |stays: u64, coins: u64| {
            format!(r#"{{"for":"rule-call","number":1,"stays":{stays},"to":{{"address":"{to}","coins":{coins}}}}}"#)
        };
        let all = |asked: &Json| {
            let Json::List(needs) = asked.get("needs") else { panic!("a list") };
            needs.iter().map(|need| need.get("holds") == &Json::Bool(true)).collect::<Vec<_>>()
        };
        assert_eq!(all(&asks(&view, &call(49_999_900, 100)).unwrap()), [true; 3]);
        assert_eq!(all(&asks(&view, &call(49_999_899, 101)).unwrap()), [true, true, false], "more than a part");
        view.contracts[0].own[0] ^= 1;
        assert_eq!(all(&asks(&view, &call(49_999_900, 100)).unwrap()), [true, false, true], "another's name");
        view.contracts[0].own[0] ^= 1;

        let (command, rest) = order(&view, "rule-call", &request(&call(49_999_900, 100))).unwrap();
        let to = format!("to={to}:0.000001");
        assert_eq!((command, rest), ("rule-call", vec!["1".into(), "stays=0.499999".into(), to]));
        std::fs::remove_dir_all(&folder).unwrap();
    }

    /// A call to a full contract gives some of the wallet's oars; what it is said to do is what the transaction says.
    #[test]
    fn a_call_to_a_full_contract_is_told_as_its_transaction_has_it() {
        let address = |seed: u8| keys::t_address(&keys::transparent(&[seed; 32], 0));
        let mut view = Ledger::new(wallet::Viewer::new(&[7; 32], 1));
        (view.t_addrs, view.end.height) = (vec![address(7)], tx::full::FULL_FROM);
        let coin = |of: u8, value| wallet::Public { tx: [of; 64], index: 1, address: 0, value };
        view.public = vec![coin(1, 9 * money::COIN)];
        let thing = |number| tx::Asset::Object { issuer: address(8), marks: 0, data: vec![number] };
        let token = tx::Token { issuer: address(8), name: [b'o'; 16], places: 2, marks: 0 };
        view.items = vec![(coin(4, 10_000), tx::Asset::Token(token, 150))];
        let shares = crate::items::code(&view.items[0].0);
        let named = |rest: &str| {
            let at = wallet::t_text(&[6; keys::T_ADDR]);
            calling(&view, &rpc::parse(&format!(r#"{{"contract":"{at}",{rest}}}"#)).unwrap()).map_err(|(code, _)| code)
        };
        let some = named(&format!(r#""words":"0aff","coins":10000,"gives":[{{"item":"{shares}","amount":"0.50"}}]"#));
        let Calling { to: whom, words, coins, gives, from, .. } = some.unwrap();
        let half = tx::Asset::Token(token, 50);
        assert_eq!((whom, words, coins, &gives), (tx::To::At([6; keys::T_ADDR]), vec![10, 255], 10_000, &vec![half]));
        assert_eq!(from, [view.items[0].clone()]);
        let code = |why| refused(&io::Error::other(why)).0;
        assert_eq!(
            [
                "there is no contract at",
                "the contract says no",
                "the call comes to more",
                "the site pays",
                "the site's call keeps",
                "this network's blocks",
                "the call cannot be"
            ]
            .map(code),
            ["contract", "refuses", "refuses", "payer", "keeps", "call", "node"]
        );
        let refused = |rest: &str| named(rest).err();
        assert_eq!(refused(r#""words":"0a""#), None, "it gives nothing");
        assert_eq!(refused(r#""words":"0""#), Some("call"));
        assert_eq!(refused(&format!(r#""gives":[{{"item":"{shares}","amount":"1.51"}}]"#)), Some("item"));
        assert_eq!(refused(r#""gives":[{"item":"09:1"}]"#), Some("item"));
        assert_eq!(calling(&view, &rpc::parse(r#"{"contract":"here"}"#).unwrap()).err().unwrap().0, "address");
        let full = tx::Full {
            to: tx::To::At([6; keys::T_ADDR]),
            words: vec![],
            coins: 10_000,
            lays: 20_000,
            gives,
            back: address(7),
            least: (9_900, vec![thing(1)]),
            until: 9,
            most: 0,
            names: tx::full::Names::new(),
        };
        let out = |thing: &tx::Asset| calls::Out { to: address(7), coins: 10_000, carries: Some(thing.clone()) };
        let ready = || {
            let rest = tx::TOutput { value: 9 * money::COIN - 1_000, t_addr: address(7) };
            let mut tx = wallet::pay(&[7; 32], &view.public, vec![rest], None, 1_000, 9, [0; 32]).unwrap();
            tx.full = Some(full.clone());
            let away = calls::Out { to: address(8), coins: 5_000, carries: None };
            let outs = vec![out(&thing(1)), out(&thing(2)), away];
            let done = calls::Done { yes: true, steps: 1, outs, made: vec![] };
            Ready { at: [6; keys::T_ADDR], tx, paid: vec![], theirs: false, done }
        };
        let says = rpc::parse(&called(4, &ready(), None)).unwrap();
        let units = |field| says.get(field).number();
        assert_eq!(["coins", "lays", "fee"].map(units), [Some(10_000), Some(20_000), Some(1_000)]);
        assert_eq!(says.get("gives").param(0).get("token").get("amount").text(), Some("0.50"));
        let (least, beside) = (says.get("least"), says.get("beside"));
        let object = |things: &Json| things.param(0).get("object").text().map(str::to_owned);
        assert_eq!((least.get("coins").number(), object(least.get("things"))), (Some(9_900), Some("01".into())));
        assert_eq!((object(beside), beside.param(1)), (Some("02".into()), &Json::Null), "the first is promised");
        let others = says.get("others");
        let to = wallet::t_text(&address(8));
        assert_eq!(
            (others.param(0).get("to").text(), others.param(0).get("coins").number()),
            (Some(&*to), Some(5_000))
        );
        assert_eq!(others.param(1), &Json::Null, "what came back here is not another's");
        // What is signed is what was shown, once.
        let service = service(Path::new("no store"));
        let waits = || Some(Called { number: 4, ready: ready(), site: None });
        *held(&service.call) = waits();
        let signs = |asked| service.calls(9, &rpc::parse(asked).unwrap(), &[7; 32]).err().unwrap().0;
        assert_eq!(
            ["{}", r#"{"asked":5}"#, r#"{"asked":4}"#, r#"{"asked":4}"#].map(signs),
            ["asked", "asked", "locked", "asked"]
        );
        // It waits no longer once another is asked about, or the wallet is locked.
        *held(&service.call) = waits();
        assert!(service.tries(&Json::Null).is_err() && held(&service.call).is_none());
        *held(&service.call) = waits();
        service.shut();
        assert!(held(&service.call).is_none());
        *held(&service.call) = waits();
        service.opened(&[7; 32]);
        assert!(held(&service.call).is_none(), "nor once it is opened again");
        let waits = || rpc::parse(&service.waits(ready(), None)).unwrap().get("asked").number().unwrap();
        let (before, now) = (waits(), waits());
        assert_eq!(signs(&format!(r#"{{"asked":{before}}}"#)), "asked", "each has a number of its own");
        assert_eq!(held(&service.call).as_ref().map(|call| call.number), Some(now));
    }

    /// Any page can ask in a site's name, so a call the site does not pay for goes to that site first too, and only what it
    /// gives back is signed and sent, with the fee as the wallet's own.
    #[test]
    fn a_call_a_site_asks_for_and_does_not_pay_waits_for_the_site() {
        use crate::draft::tests::drafted;
        let folder = crate::tests::folder("coin-serve-asked");
        let store = folder.join("store");
        let service = service(&store);
        let restore = format!(r#"{{"call":"restore","words":"{}","passphrase":"one"}}"#, *wallet::words(&[7; 32]));
        asked(&service, &restore).unwrap();
        let (address, contract) = (keys::t_address(&keys::transparent(&[7; 32], 0)), [6; keys::T_ADDR]);
        let call =
            login::Call { contract, words: vec![1], coins: 10_000, tokens: vec![], objects: vec![], payer: None };
        let (site, issued) = ("https://play.example", wallet::clock());
        let request = login::Request {
            site: site.into(),
            address,
            nonce: [9; 32],
            issued,
            expires: issued + 120,
            asks: login::Asks::Call(Box::new(call)),
        };
        let mut tx = drafted(vec![], (address, 40_000, None), None);
        tx.fee = 1_000;
        tx.full = Some(tx::Full {
            to: tx::To::At(contract),
            words: vec![1],
            coins: 10_000,
            lays: 0,
            gives: vec![],
            back: address,
            least: (0, vec![]),
            until: 9,
            most: 0,
            names: tx::full::Names::new(),
        });
        let done = calls::Done { yes: true, steps: 1, outs: vec![], made: vec![] };
        let paid = vec![wallet::Public { tx: [2; 64], index: 0, address: 0, value: 51_000 }];
        let ready = Ready { at: contract, tx, paid, theirs: false, done };
        let link = request.link("/call");
        *held(&service.call) = Some(Called { number: 4, ready, site: Some((request, format!("{site}/call"))) });

        let said = asked(&service, r#"{"call":"contract-call","asked":4,"passphrase":"one"}"#).unwrap();
        let said = rpc::parse(&said).unwrap();
        assert_eq!((said.get("to").text(), said.get("txid")), (Some("https://play.example/call"), &Json::Null));
        let answer = said.get("answer").text().unwrap();
        let (answer, tx) = login::called(site, &link, answer, wallet::clock()).unwrap();
        let (id, back) = (tx.id(), login::back(&answer, tx).unwrap());
        let (sent, paid) = held(&service.leave).as_ref().unwrap().signed(&back.encode()).expect("the one answered");
        assert_eq!((sent.id(), paid.amount, paid.fee), (id, 10_000, 1_000));
        assert!(sent.t_inputs[0].authorized_after(&[], &address, &sent.id(), 1, 1, true));
        std::fs::remove_dir_all(&folder).unwrap();
    }

    /// A site asks for a call and pays its fee: the wallet's answer goes to the site, which signs its coin, and what the
    /// site brings then is signed as it was answered.
    #[test]
    fn a_site_asks_for_a_call_and_signs_its_own_coin_before_the_wallet_sends_it() {
        [false, true].into_iter().for_each(asks_and_signs);
    }

    /// The same whether the account makes the call or the site `calls`.
    fn asks_and_signs(calls: bool) {
        use crate::draft::tests::{drafted, input};
        let folder = crate::tests::folder("coin-serve-call");
        let store = folder.join("store");
        let (service, now, site) = (service(&store), wallet::clock(), "https://play.example");
        let words = wallet::words(&[7; 32]);
        asked(&service, &format!(r#"{{"call":"restore","words":"{}","passphrase":"one"}}"#, *words)).unwrap();
        let own = |seed, index| keys::t_address(&keys::transparent(&[seed; 32], index));
        let (address, theirs, contract) = (own(7, 0), own(8, 2), [6; keys::T_ADDR]);
        let request = |address, asks, issued| login::Request {
            site: site.into(),
            address,
            nonce: [9; 32],
            issued,
            expires: issued + 120,
            asks,
        };
        // As late as a wallet takes one: making keys is slow in a test.
        let late = now + 60;
        let sign_in = |address| request(address, login::Asks::SignIn("Sign in to Example".into()), late).link("/in");
        let log = format!(r#"{{"call":"login","link":"{}","passphrase":"one","address":0}}"#, sign_in(address));
        asked(&service, &log).unwrap();

        let payer = login::Payer { coin: ([3; 64], 0), value: 90_000, most: 5_000, address: theirs, calls };
        let boat = tx::Asset::Object { issuer: theirs, marks: 0, data: vec![4] };
        let (tokens, objects) = (vec![], vec![boat.id()]);
        let call = login::Call { contract, words: vec![1], coins: 10_000, tokens, objects, payer: Some(payer) };
        let asks = |address, at| request(address, login::Asks::Call(Box::new(call.clone())), at);
        let reader = Arc::clone(&held(&service.open).as_ref().unwrap().reader);
        let mut view = Ledger::new(Viewer::new(&[7; 32], ADDRESSES));
        let made = |view: &Ledger, link: &str| site::call(link, view, &reader.key, &store).map_err(|(code, _)| code);
        let link = asks(address, late).link("/call");
        assert_eq!(made(&view, &link).err(), Some("item"), "it has no boat");
        view.items = vec![(wallet::Public { tx: [2; 64], index: 0, address: 0, value: 10_000 }, boat.clone())];
        let (calling, of, to) = made(&view, &link).unwrap();
        assert_eq!((calling.by, of.address, &*to), (0, address, "https://play.example/call"));
        assert_eq!(made(&view, &asks(own(7, 1), late).link("/call")).err(), Some("address"), "not used at the site");
        let elsewhere = login::Request { site: "https://other.example".into(), ..asks(address, late) };
        assert_eq!(made(&view, &elsewhere.link("/call")).err(), Some("address"), "used at another site");
        assert_eq!(made(&view, &sign_in(address)).err(), Some("link"));
        assert_eq!(made(&view, &asks(address, now - 300).link("/call")).err(), Some("ended"));

        let gives = vec![boat];
        let ready = || {
            let mut tx = drafted(vec![input([3; 64], Some(theirs))], (theirs, 89_995, None), None);
            tx.full = Some(tx::Full {
                to: tx::To::At(contract),
                words: vec![1],
                coins: 10_000,
                lays: 0,
                gives: gives.clone(),
                back: address,
                least: (0, vec![]),
                until: 9,
                most: 0,
                names: tx::full::Names::new(),
            });
            let done = calls::Done { yes: true, steps: 1, outs: vec![], made: vec![] };
            let paid = view.items.iter().map(|(coin, _)| coin.clone()).collect();
            Ready { at: contract, tx, paid, theirs: calls, done }
        };
        let says = rpc::parse(&called(4, &ready(), Some(&of))).unwrap();
        assert_eq!((says.get("site").text(), says.get("ends").number()), (Some(site), Some(late + 120)));
        assert_eq!(says.get("address").get("whole").text(), Some(wallet::t_text(&address).as_str()));
        assert_eq!((says.get("site_pays"), says.get("site_calls")), (&Json::Bool(true), &Json::Bool(calls)));
        let (answers, mut other) =
            (|tx: &tx::Tx| site::answers(&[7; 32], &of, tx).map_err(|(code, _)| code), ready().tx);
        other.full.as_mut().unwrap().words = vec![2];
        assert_eq!(answers(&other).err(), Some("call"), "no answer goes with another call");
        let waits =
            || *held(&service.call) = Some(Called { number: 4, ready: ready(), site: Some((of.clone(), to.clone())) });
        let signs = || {
            waits();
            rpc::parse(&asked(&service, r#"{"call":"contract-call","asked":4,"passphrase":"one"}"#).unwrap()).unwrap()
        };
        let signed = signs();
        assert_eq!(signed.get("to").text(), Some(&*to));
        let (answer, tx) = login::called(site, &link, signed.get("answer").text().unwrap(), wallet::clock()).unwrap();
        let id = tx.id();
        let [first, second] = if calls { [theirs, address] } else { [address, theirs] };
        assert!(tx.t_inputs.iter().all(|input| input.unsigned.is_some()), "no one's leave is in the answer");
        let again = tx::Tx::decode_unsigned(&tx.unsigned()).unwrap();
        assert!(site::signs(&[9; 32], &answer.request, again).is_err(), "the coin of other words");
        let whole = site::signs(&[8; 32], &answer.request, tx).unwrap();
        let (sent, paid) = held(&service.leave).as_ref().unwrap().signed(&whole.encode()).expect("the one answered");
        assert_eq!((sent.id(), paid.nullifier, paid.amount, paid.fee), (id, id, 10_000, 0));
        for (at, signer) in [first, second].iter().enumerate() {
            assert!(sent.t_inputs[at].authorized_after(&sent.t_inputs[..at], signer, &id, 1, 1, true), "coin {at}");
        }
        let brings = |tx: &tx::Tx| {
            asked(&service, &format!(r#"{{"call":"action-send","transaction":"{}"}}"#, login::hex(&tx.encode())))
        };
        assert_eq!(brings(&whole), Err("node"), "to a node that cannot be reached");
        let mut other = whole;
        other.t_outputs[0].value -= 1;
        assert_eq!(brings(&other), Err("draft"), "another than was answered");
        std::fs::remove_dir_all(&folder).unwrap();
    }

    #[test]
    fn what_the_wallet_holds_and_offers_is_listed_and_given_offered_and_bought_by_its_code() {
        let address = |seed: u8| keys::t_address(&keys::transparent(&[seed; 32], 0));
        let mut view = Ledger::new(wallet::Viewer::new(&[7; 32], 1));
        view.t_addrs = vec![address(7)];
        let coin = |of: u8, value| wallet::Public { tx: [of; 64], index: 1, address: 0, value };
        view.public = vec![coin(1, 9 * money::COIN)];
        let form = nft::Form { kind: 3, number: 412, card: [5; 64], from: "https://files.example/".into() };
        let thing = |data: Vec<u8>| tx::Asset::Object { issuer: address(8), marks: tx::PUBLIC_ONLY, data };
        let token = tx::Token { issuer: address(8), name: *b"Oa\nrs\xe2\x80\xae\0\0\0\0\0\0\0\0", places: 2, marks: 0 };
        let boat = thing(form.data(&[]).unwrap());
        view.items = vec![
            (coin(2, 10_000), boat.clone()),
            (coin(3, 10_000), thing(vec![1])),
            (coin(4, 10_000), tx::Asset::Token(token, 150)),
        ];
        let list = |view: &Ledger, of: &str| list_of(&items(view, (0, 50), None), of);
        let text = |json: &Json, field: &str| json.get(field).text().map(str::to_owned);
        let [oars, object, nft] = &list(&view, "items")[..] else { panic!("three") };
        let code = text(nft, "item").unwrap();
        assert_eq!((&*code, nft.get("holds").number()), ("0202020202020202:1", Some(10_000)));
        assert_eq!(
            (text(nft, "marks"), text(nft, "issuer")),
            (Some("Public only".into()), Some(wallet::t_text(&address(8))))
        );
        let says = nft.get("nft");
        assert_eq!((says.get("kind").number(), says.get("number").number()), (Some(3), Some(412)));
        assert_eq!((text(says, "card"), text(says, "from")), (Some(rpc::hex(&[5; 64])), Some(form.from.clone())));
        assert_eq!((text(object, "object"), object.get("nft")), (Some("01".into()), &Json::Null));
        assert_eq!(
            (text(oars.get("token"), "name"), text(oars.get("token"), "amount")),
            (Some("Oa rs".into()), Some("1.50".into())),
            "in one line, with nothing that turns the words beside it"
        );
        assert_eq!((oars.get("object"), nft.get("token")), (&Json::Null, &Json::Null));

        assert_eq!((text(nft, "address"), nft.get("height")), (Some(wallet::t_text(&address(7))), &Json::Null));
        let came = |tx, height| Told { height, ..told(tx, Did::Came, 0) };
        view.history = vec![came([2; 64], 31), came([9; 64], 32)];
        assert_eq!(list(&view, "items")[2].get("height").number(), Some(31), "since when it lies there");
        view.history.clear();
        let page = rpc::parse(&items(&view, (1, 1), None)).unwrap();
        let of = |of: &str| page.get("of").get(of).number();
        let Json::List(one) = page.get("items") else { panic!("a list") };
        assert_eq!(
            (one.len(), one[0].get("object").text(), of("items"), of("offers")),
            (1, Some("01"), Some(3), Some(0))
        );

        let asks = |view: &Ledger, call: &str, rest: &str| {
            let order = order(view, call, &rpc::parse(&format!("{{{rest}}}")).unwrap()).map_err(|(code, _)| code);
            let fee = fee(view, &reader(), &rpc::parse(&format!(r#"{{"for":"{call}",{rest}}}"#)).unwrap())
                .map_err(|(code, _)| code);
            let fee = fee.map(|fee| rpc::parse(&fee).unwrap().get("fee").number().unwrap());
            order.map(|(command, rest)| (command, rest, fee))
        };
        let to = wallet::t_text(&address(9));
        let given = asks(&view, "item-give", &format!(r#""item":"{code}","to":"{to}""#)).unwrap();
        assert_eq!((given.0, &given.1, given.2.is_ok()), ("item-give", &vec![code.clone(), to.clone()], true));
        let private = wallet::text(&keys::address(&[9; 32], 0));
        assert_eq!(asks(&view, "item-give", &format!(r#""item":"{code}","to":"{private}""#)).unwrap_err(), "address");
        assert_eq!(asks(&view, "item-give", &format!(r#""to":"{to}""#)).unwrap_err(), "item");
        let none = asks(&view, "item-give", &format!(r#""item":"09:1","to":"{to}""#)).unwrap();
        assert_eq!(none.2, Err("item"), "no such item");
        let offers = |rest: &str| asks(&view, "offer-make", &format!(r#""item":"{code}",{rest}"#));
        assert_eq!(offers(r#""price":50000000"#).unwrap().1, [&code, "0.5", "-"]);
        assert_eq!(offers(&format!(r#""price":50000000,"buyer":"{to}""#)).unwrap().1, [&code, "0.5", "-", &to]);
        assert_eq!((offers(r#""price":999"#), offers(r#""price":5000,"buyer":7"#)), (Err("amount"), Err("address")));

        let (offer, change) = (view.offer(50_000_000, None).unwrap(), (address(7), 2_000, 0));
        let made = offer.makes(&[7; 32], (&coin(2, 10_000), boat), &view.public, change, [1; 32]).unwrap();
        let lot = Lot::of(&made, &offer.seller, &offer.key).unwrap();
        (view.items, view.offers) = (vec![], vec![lot.clone()]);
        view.sent.push(Sent::of(&lot.takes(address(9), false, 0), 0));
        let [listed] = &list(&view, "offers")[..] else { panic!("one") };
        assert_eq!((listed.get("price").number(), listed.get("waits")), (Some(50_000_000), &Json::Bool(true)));
        assert_eq!((text(listed, "offer"), listed.get("buyer")), (Some(lot.text()), &Json::Null));
        assert_eq!(listed.get("nft").get("number").number(), Some(412));
        let code = text(listed, "item").unwrap();
        assert_eq!(asks(&view, "offer-cancel", &format!(r#""item":"{code}""#)).unwrap().2, Err("item"), "it was sold");
        view.sent.clear();
        assert!(asks(&view, "offer-cancel", &format!(r#""item":"{code}""#)).unwrap().2.is_ok());
        let said = quote(&lot.text());
        let bought = asks(&view, "offer-buy", &format!(r#""offer":{said}"#)).unwrap();
        assert_eq!((bought.0, &bought.1, bought.2.is_ok()), ("offer-buy", &vec![lot.text()], true));
        assert_eq!(asks(&view, "offer-buy", r#""offer":"a boat""#).unwrap_err(), "offer");
        view.gone = vec![(3, (lot.coin.tx, 0))];
        assert_eq!(asks(&view, "offer-buy", &format!(r#""offer":{said}"#)).unwrap().2, Err("gone"));
    }

    #[test]
    fn what_lies_in_the_notes_is_listed_paid_put_up_for_sale_and_taken_out_by_its_place() {
        let address = |seed: u8| keys::t_address(&keys::transparent(&[seed; 32], 0));
        let token = tx::Token { issuer: address(8), name: *b"Oars\0\0\0\0\0\0\0\0\0\0\0\0", places: 2, marks: 0 };
        let oars = tx::Asset::Token(token, 150);
        let mut view = Ledger::new(wallet::Viewer::new(&[7; 32], 1));
        let note = |n: u8, value, thing| wallet::Owned {
            pool: 0,
            position: n.into(),
            height: 30,
            address: 0,
            owner: keys::address(&[7; 32], 0).owner,
            note: note::Note { value, thing, rho: [n; 64], memo: [0; note::MEMO], lock: None },
            r: Zeroizing::new([0; 64]),
            cm2: [0; 64],
            nullifier: [n; 64],
            returned: false,
        };
        let held = |n, amount, asset| (note(n, 90_000, note::Thing { amount, asset }), [[0; 64]; tree::DEPTH]);
        view.notes = vec![held(4, 150, oars.id()), held(5, 1, [3; 64])];
        view.notes.push((note(6, money::COIN, note::Thing::NONE), [[0; 64]; tree::DEPTH]));
        view.forms = vec![oars];
        let listed = rpc::parse(&items(&view, (0, 50), None)).unwrap();
        let Json::List(private) = listed.get("private") else { panic!("a list") };
        let [unknown, oars] = &private[..] else { panic!("two") };
        assert_eq!((unknown.get("place").number(), unknown.get("issuer")), (Some(5), &Json::Null));
        assert_eq!((oars.get("much").text(), oars.get("coins").number()), (Some("1.50"), Some(90_000)));
        assert_eq!((oars.get("price"), oars.get("waits")), (&Json::Null, &Json::Bool(false)));
        assert_eq!(oars.get("token").get("name").text(), Some("Oars"));
        let theirs = rpc::parse(&items(&view, (0, 50), Some(address(8)))).unwrap();
        assert_eq!(theirs.get("of").get("private").number(), Some(1), "of the one known to be its");

        let (private, public) = (wallet::text(&keys::address(&[9; 32], 0)), wallet::t_text(&address(9)));
        let asks = |call: &str, rest: String| {
            let request = |text: String| rpc::parse(&text).unwrap();
            let (command, rest) =
                order(&view, call, &request(format!("{{{rest}}}"))).map_err(|(code, _)| code).and_then(|order| {
                    let fee = fee(&view, &reader(), &request(format!(r#"{{"for":"{call}",{rest}}}"#)));
                    fee.map(|_| order).map_err(|(code, _)| code)
                })?;
            assert_eq!(command, call);
            Ok::<_, &str>(rest)
        };
        let words = |words: &[&str]| Ok(words.iter().map(|word| (*word).to_owned()).collect::<Vec<_>>());
        let pays = |rest: &str| asks("item-pay", format!(r#""place":4,"to":"{private}"{rest}"#));
        assert_eq!(pays(""), words(&["4", &private]));
        assert_eq!(pays(r#","much":"0.50","memo":"two of them""#), words(&["4", &private, "0.50", "two of them"]));
        assert_eq!(pays(r#","memo":"all""#), Err("amount"));
        assert_eq!(pays(r#","much":"1.51""#), Err("funds"));
        assert_eq!(asks("item-pay", format!(r#""place":4,"to":"{public}""#)), Err("address"));
        assert_eq!(asks("item-pay", format!(r#""place":6,"to":"{private}""#)), Err("item"), "coins alone");
        assert_eq!(asks("item-unshield", format!(r#""place":4,"to":"{public}""#)), words(&["4", &public]));
        assert_eq!(asks("sale-make", r#""place":4,"price":50000000,"much":"1""#.into()), words(&["4", "0.5", "1"]));
        assert_eq!(asks("sale-make", r#""place":4,"price":0"#.into()), Err("amount"));
        assert_eq!(asks("sale-cancel", r#""place":4"#.into()), Err("item"), "not for sale");
        assert_eq!(asks("sale-buy", r#""offer":"nlz""#.into()), Err("offer"));
        assert_eq!(asked(&service(Path::new("none")), r#"{"call":"sale-read","offer":"nlz"}"#), Err("offer"));
    }

    #[test]
    fn one_issuers_things_are_listed_and_counted_alone() {
        let home = keys::t_address(&keys::transparent(&[7; 32], 0));
        let mut view = Ledger::new(wallet::Viewer::new(&[7; 32], 1));
        view.t_addrs = vec![home];
        let coin = |of: u8, value| wallet::Public { tx: [of; 64], index: 0, address: 0, value };
        let thing = |of: u8| tx::Asset::Object { issuer: [of; keys::T_ADDR], marks: 0, data: vec![9] };
        view.items = [(1, 5), (2, 8), (3, 8), (4, 5), (6, 8)].map(|(at, of)| (coin(at, 10_000), thing(of))).into();
        let offer = view.offer(5_000, None).unwrap();
        let made = [8, 5, 8].map(|of| {
            let held = (&coin(of, 10_000), thing(of));
            offer.makes(&[7; 32], held, &[coin(9, 90_000)], (home, 2_000, 0), [1; 32]).unwrap()
        });
        view.offers = made.iter().map(|made| Lot::of(made, &offer.seller, &offer.key).unwrap()).collect();
        let by = |from, of: Option<u8>| {
            let page = items(&view, (from, 2), of.map(|of| [of; keys::T_ADDR]));
            let codes = |of: &str| {
                let first = |one: &Json| one.get("item").text().unwrap()[..2].to_owned();
                list_of(&page, of).iter().map(first).collect::<Vec<_>>()
            };
            let count = rpc::parse(&page).unwrap();
            let [held, open] = ["items", "offers"].map(|of| count.get("of").get(of).number().unwrap());
            (codes("items"), codes("offers").len(), held, open)
        };
        let codes = |of: &[&str]| of.iter().map(|of| (*of).to_owned()).collect::<Vec<_>>();
        assert_eq!(by(0, None), (codes(&["06", "04"]), 2, 5, 3));
        assert_eq!(by(0, Some(5)), (codes(&["04", "01"]), 1, 2, 1));
        assert_eq!(by(1, Some(5)), (codes(&["01"]), 0, 2, 1));
        assert_eq!(by(2, Some(8)), (codes(&["02"]), 0, 3, 2));
        assert_eq!(by(0, Some(4)), (vec![], 0, 0, 0), "none of that one's");
    }

    #[test]
    fn what_became_of_an_item_stands_in_the_activity_in_place_of_its_payment() {
        let (mut view, with) = (Ledger::new(wallet::Viewer::new(&[7; 32], 1)), [9; keys::T_ADDR]);
        (view.end.height, view.t_addrs) = (60, vec![keys::t_address(&keys::transparent(&[7; 32], 0))]);
        let coin = |of: u8, value| wallet::Public { tx: [of; 64], index: 0, address: 0, value };
        (view.public, view.items) = (vec![coin(1, 90_000)], vec![(coin(2, 10_000), boat())]);
        let to = tx::TOutput { value: 10_000, t_addr: with };
        let given = wallet::give(&[7; 32], (&coin(2, 10_000), boat()), &view.public, (to, [3; 48]), (700, 60), [1; 32]);
        let given = given.unwrap();
        let paid = |tx, mined| {
            let paid = Paid::sent(tx, crate::listed(&with), (10_000, 700, 59), [0; note::MEMO]);
            Paid { open: true, mined, ..paid }
        };
        let lines = |view: &Ledger, sent: &[tx::Tx]| {
            let lines = list_of(&activity(view, None, (0, 50), &[], sent), "items");
            let text = |line: &Json, of: &str| line.get(of).text().unwrap_or_default().to_owned();
            let line = |line: &Json| {
                (text(line, "kind"), text(line, "did"), text(line, "state"), line.get("fee").number().unwrap())
            };
            (lines.iter().map(line).collect::<Vec<_>>(), lines)
        };
        let line = |kind: &str, did: &str, state: &str, fee| (kind.to_owned(), did.to_owned(), state.to_owned(), fee);

        // On its way, then mined, then in a wallet made again from its words, which has no list of what it paid.
        (view.paid, view.sent) = (vec![paid(given.id(), None)], vec![Sent::of(&given, 59)]);
        assert_eq!(lines(&view, &[]).0, [line("sent_public", "", "waiting", 700)]);
        let (shown, whole) = lines(&view, std::slice::from_ref(&given));
        assert_eq!(shown, [line("item", "given", "waiting", 700)]);
        assert_eq!((whole[0].get("with").text(), whole[0].get("height")), (Some(&*wallet::t_text(&with)), &Json::Null));
        assert_eq!(
            (whole[0].get("object").text(), whole[0].get("id").text()),
            (Some("820102"), Some(&*rpc::hex(&given.id())))
        );
        view.sent.clear();
        assert_eq!(lines(&view, std::slice::from_ref(&given)).0, [line("sent_public", "", "dropped", 700)]);
        view.history = view.tells(&given, None, 60);
        for listed in [vec![paid(given.id(), Some(60))], vec![]] {
            view.paid = listed;
            assert_eq!(lines(&view, std::slice::from_ref(&given)).0, [line("item", "given", "mined", 700)]);
        }

        // A call to a contract has a line of its own, whatever came of it.
        let call = |did| Told { asset: None, fee: 700, ..told(given.id(), did, 0) };
        (view.paid, view.history) = (vec![paid(given.id(), Some(60))], vec![call(Did::Refused)]);
        let (shown, whole) = lines(&view, &[]);
        assert_eq!(shown, [line("call", "refused", "mined", 700)]);
        assert_eq!(whole[0].get("issuer"), &Json::Null);
        view.history = vec![call(Did::Called), Told { fee: 0, ..told(given.id(), Did::Bought, 0) }];
        let two = [line("call", "called", "mined", 700), line("item", "bought", "mined", 0)];
        assert_eq!(lines(&view, &[]).0, two);
        view.paid.clear();

        // Two sold at once have a line each, the first with all the coins that came; a coin of another transaction has its
        // own line.
        let sold = |price, got| Told { got, height: 61, ..told([4; 64], Did::Sold, price) };
        view.history = vec![sold(5_000, 11_000), sold(6_000, 0)];
        let came = |of, index, value| wallet::Move { tx: [of; 64], index, address: 0, value, height: 61, spent: false };
        view.moves = vec![came(4, 0, 5_000), came(4, 1, 6_000), came(5, 0, 7_000)];
        let (shown, whole) = lines(&view, &[]);
        let state = "mined";
        assert_eq!(
            shown,
            [line("item", "sold", state, 0), line("item", "sold", state, 0), line("received", "", state, 0)]
        );
        let money = |line: &Json| ["amount", "got", "price"].map(|of| line.get(of).number());
        assert_eq!(
            (money(&whole[0]), money(&whole[1])),
            ([Some(0), Some(11_000), Some(5_000)], [Some(0), Some(0), Some(6_000)])
        );
        assert_eq!(whole[2].get("amount").number(), Some(7_000));
        assert_eq!(whole[1].get("id").text(), Some(&*format!("{}-1", "04".repeat(64))));
    }

    /// The list `of` of an answer.
    fn list_of(answer: &str, of: &str) -> Vec<Json> {
        let Some(Json::Object(fields)) = rpc::parse(answer) else { panic!("an object") };
        let Some((_, Json::List(list))) = fields.into_iter().find(|(name, _)| name == of) else { panic!("a list") };
        list
    }

    /// What `tx` did with the boat, `price` asked, and no more.
    fn told(tx: Digest, did: Did, price: u64) -> Told {
        Told { tx, height: 0, did, asset: Some(boat()), price, amount: 0, got: 0, fee: 0, with: None }
    }

    fn boat() -> tx::Asset {
        tx::Asset::Object { issuer: [8; keys::T_ADDR], marks: 0, data: vec![130, 1, 2] }
    }

    #[test]
    fn public_coins_sent_to_a_private_address_are_a_shield_to() {
        let view = Ledger::new(Viewer::new(&[5; 32], ADDRESSES));
        let theirs = wallet::text(&keys::address(&[0x42; 32], 0));
        let request = format!(r#"{{"from":"public","to":"{theirs}","amount":150000000,"memo":"m"}}"#);
        let ordered = order(&view, "send", &rpc::parse(&request).unwrap()).map_err(|(code, _)| code);
        assert_eq!(ordered, Ok(("shield-to", vec![theirs, "1.5".to_owned(), "m".to_owned()])));
    }

    #[test]
    fn several_people_are_paid_by_one_send() {
        let mut view = Ledger::new(Viewer::new(&[5; 32], ADDRESSES));
        let [a, b] = [1, 2].map(|seed| wallet::text(&keys::address(&[seed; 32], 0)));
        let open = wallet::t_text(&[9; keys::T_ADDR]);
        let people = |list: &str| rpc::parse(&format!(r#"{{"for":"send","people":[{list}]}}"#)).unwrap();
        let one = |to: &str, amount: u64, memo: &str| format!(r#"{{"to":"{to}","amount":{amount},"memo":"{memo}"}}"#);
        let both = people(&[one(&a, 150_000_000, "two words\\nand a line"), one(&b, 5, "")].join(","));
        let (command, rest) = order(&view, "send", &both).unwrap();
        assert_eq!((command, rest.len()), ("pay", 6));
        // What the command makes of those words: each their own amount and memo, a line break in one and all.
        let rest: Vec<&str> = rest.iter().map(String::as_str).collect();
        let paid = crate::payees(&rest).unwrap();
        assert_eq!(paid.iter().map(|(_, amount, _)| *amount).collect::<Vec<_>>(), [150_000_000, 5]);
        let owner = |to: &str| wallet::parse(to).unwrap().owner;
        assert!(paid[0].0.owner == owner(&a) && paid[1].0.owner == owner(&b));
        assert!(paid[0].2.starts_with(b"two words\nand a line\0") && paid[1].2 == [0; note::MEMO]);
        assert!(crate::payees(&rest[..5]).is_err(), "one of them without a memo's place");
        for (list, code, why) in [
            (String::new(), "people", "nobody"),
            ([one(&a, 5, ""), one("x", 5, "")].join(","), "address", "payee 2"),
            ([one(&a, 5, ""), one(&open, 5, "")].join(","), "address", "payee 2"),
            ([one(&a, 0, ""), one(&b, 5, "")].join(","), "amount", "payee 1"),
            (one(&a, 5, &"m".repeat(note::MEMO + 1)), "memo", "payee 1"),
        ] {
            let (is, says) = order(&view, "send", &people(&list)).unwrap_err();
            assert!(is == code && says.starts_with(why), "{is} {says}");
            assert_eq!(fee(&view, &reader(), &people(&list)).unwrap_err().0, code);
        }
        assert_eq!(fee(&view, &reader(), &both).unwrap_err().0, "funds", "no notes");
        // From the public coins: one transaction, and the fee of a transaction with that many notes.
        let from = |list: &str| rpc::parse(&format!(r#"{{"for":"send","from":"public","people":[{list}]}}"#)).unwrap();
        let both = from(&[one(&a, 500_000, ""), one(&b, 500_000, "")].join(","));
        assert_eq!(order(&view, "send", &both).unwrap().0, "shield-to");
        view.public = vec![wallet::Public { tx: [1; 64], index: 0, address: 0, value: 5_000_000 }];
        let priced = wallet::gather(&view.public, 1_000_000, 2, view.end.height, view.scale()).unwrap().1;
        assert_eq!(*fee(&view, &reader(), &both).unwrap(), format!(r#"{{"fee":{priced},"payments":1}}"#));
    }

    /// What a payment from the notes did beside paying has one line, with what it took from the private balance or
    /// brought it, and is out until it is mined.
    #[test]
    fn what_a_private_payment_did_is_listed_in_its_place() {
        let seed = [5; 32];
        let reader = Reader::new(&seed, &std::env::temp_dir().join(format!("coin-serve-deed-{}", std::process::id())));
        let mut view = Ledger::new(Viewer::new(&seed, ADDRESSES));
        view.end.height = 100;
        let oars =
            tx::Token { issuer: [7; keys::T_ADDR], name: *b"oar\0\0\0\0\0\0\0\0\0\0\0\0\0", marks: 0, places: 1 };
        view.forms = vec![tx::Asset::Token(oars, 1)];
        let (home, oar) = (keys::address(&seed, 0).owner, view.forms[0].id());
        let done = |n: u8, owner, (act, much, price, amount, got)| {
            let deed = Deed { act, asset: if much > 0 { oar } else { [0; 64] }, much, price, amount, got };
            Paid { deed: Some(deed), ..Paid::sent([n; 64], owner, (9, 7, n.into()), [0; note::MEMO]) }
        };
        view.paid = vec![
            done(90, [3; 64], (Act::Bought, 25, 500, 480, 0)),
            done(91, [3; 64], (Act::Given, 25, 0, 10, 0)),
            done(92, home, (Act::PaidIn, 0, 0, 1_000, 0)),
            done(93, home, (Act::TakenBack, 0, 0, 0, 600)),
        ];
        let sent = |paid: &Paid| {
            let (key, at, spends) = (paid.nullifier, paid.at, vec![paid.nullifier]);
            Sent { key, at, pool: Some(0), ends: None, aged: None, id: None, spends }
        };
        view.sent = view.paid.iter().map(sent).collect();
        let balance = rpc::parse(&balance(&view, &reader, false, false, &[])).unwrap();
        assert_eq!(balance.get("pending_out").number(), Some(487 + 17 + 1_007), "what comes back pays its own fee");
        let listed = rpc::parse(&activity(&view, Some(home), (0, 10), &[], &[])).unwrap();
        let Json::List(items) = listed.get("items") else { panic!("a list") };
        let told = |item: &Json| {
            let text = |key: &str| item.get(key).text().unwrap_or("-").to_owned();
            assert_eq!((item.get("private"), text("state").as_str()), (&Json::Bool(true), "waiting"));
            let units = ["amount", "got", "fee", "price"].map(|key| item.get(key).number().unwrap());
            let what = item.get("token").get("amount").text().unwrap_or("-").to_owned();
            (text("kind") + " " + &text("did"), units, what, item.get("to").text().is_some())
        };
        let is = |words: &str, units, what: &str, to| (words.to_owned(), units, what.to_owned(), to);
        assert_eq!(
            items.iter().map(told).collect::<Vec<_>>(),
            [
                is("rule taken_back", [0, 600, 7, 0], "-", false),
                is("rule paid_in", [1_000, 0, 7, 0], "-", false),
                is("item given", [10, 0, 7, 0], "2.5", true),
                is("item bought", [480, 0, 7, 500], "2.5", false),
            ]
        );
    }

    #[test]
    fn the_balance_and_the_history_as_the_app_shows_them() {
        let seed = [5; 32];
        let reader = Reader::new(&seed, &std::env::temp_dir().join(format!("coin-serve-none-{}", std::process::id())));
        let mut view = Ledger::new(Viewer::new(&seed, ADDRESSES));
        view.t_addrs = reader.t_addrs[..ADDRESSES as usize].to_vec();
        view.end.height = 100;
        let own = keys::address(&seed, 0).owner;
        let paid = |owner, amount, at: u64, mined| {
            let nullifier = [u8::try_from(at).unwrap(); 64];
            let public = owner == own;
            Paid { mined, public, ..Paid::sent(nullifier, owner, (amount, 7, at), [0; note::MEMO]) }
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
        let listed = rpc::parse(&activity(&view, Some(own), (0, 10), &[], &[])).unwrap();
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
        let page = rpc::parse(&activity(&view, Some(own), (5, 10), &[], &[])).unwrap();
        assert_eq!(page.get("items").param(0).get("amount").number(), Some(1_000));
        let fee = |text: &str| {
            fee(&view, &reader, &rpc::parse(text).unwrap()).map(|ok| ok.to_string()).map_err(|(code, _)| code)
        };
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
        assert_eq!(sending(r#"{"from":"public","to":"x","amount":5}"#.into()), Err("address"), "not an address");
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
