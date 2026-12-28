//! Calls to full contracts (spec: "Full contracts"). Whoever makes a call names what it comes to of the contracts' stores
//! and says how many steps it may take. The wallet finds both by doing the call here first, on what a node says the
//! contracts have, and so knows what comes back before it signs anything.

use crate::fees::{TOGETHER, fee_at, gather_beside};
use crate::public::open;
use crate::spending::funded;
use crate::told::{less, summed};
use crate::{Ledger, Public, crumbs, t_text, total};
use calls::{Call, Contract, Contracts, Done};
use keys::{Seed, T_ADDR, T_KEY, T_SIGNATURE, TAddr};
use login::Payer;
use peer::Message;
use std::cmp::Reverse;
use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Error, ErrorKind};
use std::time::Instant;
use tx::{Asset, DEPOSIT, FREEZABLE, Full, TInput, TOutput, To, Tx, full};

/// Blocks a call may wait to be mined: what it was tried on is older with each.
pub const UNTIL: u64 = login::STANDS;
/// What a call lays for growth while it is tried: more than all it names can grow by.
const MUCH: u64 = DEPOSIT << 16;
/// Steps a call may take beside a quarter more than it took here: another's call before it may give it more to do.
const MORE: u64 = 50_000;

/// The questions of a call, answered until `end`: a node that is slow with each keeps a wallet no longer than with one.
pub fn within(
    end: Instant,
    mut ask: impl FnMut(Message) -> io::Result<Message>,
) -> impl FnMut(Message) -> io::Result<Message> {
    move |question| if Instant::now() < end { ask(question) } else { Err(ErrorKind::TimedOut.into()) }
}

/// A call this wallet makes by one of its public addresses, where whatever comes back goes.
pub struct Calling {
    /// The number of that address.
    pub by: u32,
    /// The contract, or the program of a new one.
    pub to: To,
    /// The words for its program.
    pub words: Vec<u8>,
    /// The coins it is given, those that lie on the things it is given among them.
    pub coins: u64,
    /// The tokens and objects it is given.
    pub gives: Vec<Asset>,
    /// The wallet's coins that hold those. What is left of a token stays the wallet's.
    pub from: Vec<(Public, Asset)>,
    /// A site's coin that pays the fee, if this wallet does not. The site may make the call too.
    pub payer: Option<Payer>,
}

/// A call that was tried and waits to be signed: whoever is shown it signs that transaction and no other.
pub struct Ready {
    /// The contract. A new one's address is of the first coin that pays, and so not in a transaction that is unsigned.
    pub at: TAddr,
    /// Its transaction, without this wallet's coins and unsigned: a site's coin that pays the fee is in it.
    pub tx: Tx,
    /// The wallet's coins that pay for it.
    pub paid: Vec<Public>,
    /// Whether the site makes the call, and not this wallet: the site's coin stays first then.
    pub theirs: bool,
    /// What the call came to here.
    pub done: Done,
}

impl Ready {
    /// The transaction, signed for this wallet's coins.
    #[must_use]
    pub fn signed(self, seed: &Seed, randomness: [u8; 32]) -> Tx {
        funded(seed, (&self.paid, usize::from(self.theirs)), self.tx, None, randomness)
    }

    /// The tokens and objects that came back here and that the call does not ask for ([`Full::least`]): done after others'
    /// calls, it may bring others.
    pub fn beside(&self) -> impl Iterator<Item = &Asset> {
        let full = self.tx.full.as_ref();
        let named = move |thing: &Asset| full.is_some_and(|full| full.least.1.iter().any(|it| it.id() == thing.id()));
        let back = self.done.outs.iter().filter(move |out| full.is_some_and(|full| full.back == out.to));
        back.filter_map(|out| out.carries.as_ref()).filter(move |thing| !named(thing))
    }
}

impl Calling {
    /// The call a site asks the account at the wallet's address `by` to make. `None` if the address has not what it gives,
    /// or that waits in another transaction.
    #[must_use]
    pub fn asked(call: &login::Call, by: u32, ledger: &Ledger) -> Option<Self> {
        let lies = || ledger.items.iter().filter(|(coin, _)| coin.address == by && ledger.unsent(&coin.mark()));
        let (mut from, mut gives) = (vec![], vec![]);
        for (amount, token) in &call.tokens {
            let some = |held: &(Public, Asset)| match &held.1 {
                Asset::Token(is, some) if is == token => *some,
                _ => 0,
            };
            let mut coins: Vec<_> = lies().filter(|held| some(held) > 0).collect();
            coins.sort_by_key(|held| Reverse(some(held)));
            let mut left = *amount;
            for held in coins {
                if left > 0 {
                    left = left.saturating_sub(some(held));
                    from.push(held.clone());
                }
            }
            (left == 0).then(|| gives.push(Asset::Token(*token, *amount)))?;
        }
        for id in &call.objects {
            let held = lies().find(|(_, asset)| matches!(asset, Asset::Object { .. }) && asset.id() == *id)?;
            from.push(held.clone());
            gives.push(held.1.clone());
        }
        let (to, words) = (To::At(call.contract), call.words.clone());
        Some(Self { by, to, words, coins: call.coins, gives, from, payer: call.payer })
    }

    /// The call tried here, and its transaction. `ask` hands a node a question about the chain and gives its answer.
    ///
    /// # Errors
    /// If `ask` errs or answers something else, the contract says no, or the wallet has too little for it.
    pub fn ready(self, ledger: &Ledger, ask: impl FnMut(Message) -> io::Result<Message>) -> io::Result<Ready> {
        let short = || Error::other("too little at the public address of this wallet that makes the call");
        let (height, scale) = (ledger.end.height, ledger.scale());
        if !(full::FULL_FROM..).contains(&height) {
            return Err(Error::other("this network's blocks do not carry contracts yet"));
        }
        let Calling { by, to: contract, words, coins, gives, from, payer } = self;
        if gives.iter().any(|thing| thing.marks() & FREEZABLE != 0) {
            return Err(Error::other("a token its issuer can freeze is not given to a contract"));
        }
        let home = ledger.payable(by).ok_or(ErrorKind::InvalidData)?;
        let loose: Vec<Public> = ledger.loose().filter(|coin| coin.address == by).cloned().collect();
        let to = match &contract {
            To::At(at) => *at,
            // The largest pays first (`gather_beside`), and a new contract's address is of the first.
            To::New(new) => {
                let first = loose.iter().min_by_key(|coin| Reverse(coin.value)).ok_or_else(short)?;
                keys::t_full(&full::program(new), &first.tx, first.index)
            }
        };
        let (until, names) = (height.saturating_add(UNTIL), full::Names::new());
        let least = (0, vec![]);
        let theirs = payer.filter(|payer| payer.calls);
        let by = theirs.map_or(home, |payer| payer.address);
        let full = Full { to: contract, words, coins, lays: 0, gives, back: home, least, until, most: 0, names };
        let (mut full, done) = tried((to, by, (height, ledger.told_time())), full, ask)?;
        if theirs.is_some() {
            let whole = returned(&full, &done).then_some(());
            whole.ok_or_else(|| Error::other("the site's call keeps what it is given"))?;
            // All the coins, or it is a no in the block as well: others' calls may be done before it.
            full.least.0 = full.coins;
        }

        let kept = less(&summed(from.iter().map(|(_, thing)| thing)), &summed(full.gives.iter()));
        let outs: Vec<_> = kept.iter().map(|thing| TOutput { value: thing.deposit(), t_addr: home }).collect();
        let held: Vec<Public> = from.into_iter().map(|(coin, _)| coin).collect();
        let mut pays = outs.iter().map(|out| out.value).chain([full.coins, full.lays]);
        let pays = pays.try_fold(0u64, u64::checked_add).ok_or(ErrorKind::InvalidInput)?;
        let carried: usize = kept.iter().map(|thing| 2 + thing.encode().len()).sum();
        let beside = 4 + full.encode().len() + carried + tx::open_bytes(0, 0, outs.len() + 1, height);
        // A call pays for its bytes or its steps, whichever is more.
        let steps = full.floor().saturating_mul(scale);
        let holds = total(&held).ok_or(ErrorKind::InvalidData)?;
        let (mut paid, own, rest) = if let Some(payer) = &payer {
            let paid = covers(&loose, holds, pays).ok_or_else(short)?;
            let bytes = beside + tx::open_bytes(paid.len() + held.len() + 1, 2, 1, height);
            let fee = fee_at(0, 0, bytes, scale).ok_or_else(short)?.max(steps);
            let rest = payer.value.checked_sub(fee).filter(|_| fee <= payer.most);
            let rest = rest.ok_or_else(|| Error::other("the site pays less than the fee"))?;
            (paid, 0, Some((payer, fee, rest)))
        } else {
            let more = pays.saturating_sub(holds);
            let gathers = |more| gather_beside(&loose, &held, (beside, false), more, height, scale).ok_or_else(short);
            let (mut paid, mut fee) = gathers(more)?;
            if fee < steps {
                (paid, fee) = gathers(more.saturating_add(steps - fee))?;
                fee = fee.max(steps);
            }
            (paid, fee, None)
        };
        paid.extend(held);
        let left = total(&paid).and_then(|all| all.checked_sub(pays)?.checked_sub(own)).ok_or_else(short)?;
        let (left, own) = (left - crumbs(left), own + crumbs(left));
        let change = (left > 0).then_some(TOutput { value: left, t_addr: home });
        let fee = own + rest.map_or(0, |(_, fee, _)| fee);
        let rests = rest.map(|(payer, _, rest)| TOutput { value: rest, t_addr: payer.address });
        let mut tx = open(outs.into_iter().chain(change).chain(rests).collect(), None, fee, height);
        tx.t_inputs = payer.iter().map(unsigned).collect();
        (tx.carried, tx.full) = ((0..).zip(kept).collect(), Some(full));
        Ok(Ready { at: to, tx, paid, theirs: theirs.is_some(), done })
    }
}

/// The fewest of `loose`, the largest first, that hold what a call takes with `held` more and leave what an output can hold,
/// or nothing. The caller's coin comes first, so it is one at least where nothing is `held`.
fn covers(loose: &[Public], held: u64, takes: u64) -> Option<Vec<Public>> {
    let mut coins = loose.to_vec();
    coins.sort_by_key(|coin| Reverse(coin.value));
    let left = |these: &[Public]| total(these)?.checked_add(held)?.checked_sub(takes);
    let fits = |these: &&[Public]| left(these).is_some_and(|left| crumbs(left) == 0);
    (usize::from(held == 0)..=coins.len().min(TOGETHER)).map(|n| &coins[..n]).find(fits).map(<[_]>::to_vec)
}

/// The coin of `payer` as an input its owner has yet to sign.
fn unsigned(payer: &Payer) -> TInput {
    TInput {
        tx: payer.coin.0,
        index: payer.coin.1,
        key: [0; T_KEY].into(),
        other: [0; T_ADDR],
        signature: [0; T_SIGNATURE].into(),
        locked: None,
        fallback: None,
        multi: None,
        unsigned: Some((payer.address, [0; 64])),
    }
}

/// The least that has to come back to `home`, by what came here: a hundredth less of the coins and of each token, since
/// others' calls may be done before it, and each object the contracts had. One they make may turn out otherwise then, and
/// more than a call can name are left out. None if the coins add up past a number: only a node that lies says so much.
fn least(done: &Done, home: TAddr) -> Option<(u64, Vec<Asset>)> {
    let part = |all: u64| all - all / 100;
    let came = || done.outs.iter().filter(|out| out.to == home);
    let made = |thing: &Asset| done.made.iter().any(|(made, other)| *made && other == thing);
    let things = summed(came().filter_map(|out| out.carries.as_ref())).into_iter().filter_map(|thing| match thing {
        Asset::Token(token, amount) => Some(Asset::Token(token, part(amount))),
        Asset::Object { .. } => (!made(&thing)).then_some(thing),
    });
    let coins = came().try_fold(0, |all: u64, out| all.checked_add(out.coins))?;
    Some((part(coins), things.take(full::GIVES).collect()))
}

/// Whether a call gives back all it is given. A contract may keep things for whoever calls it, and in a site's call that is
/// the site. So nothing goes to another address, all the coins come back, and so does each thing, but for what of its own
/// the contract that makes it destroyed: for an object that is another of that contract, and a token may be used up.
fn returned(full: &Full, done: &Done) -> bool {
    let changed = |to: bool| summed(done.made.iter().filter(|(made, _)| *made == to).map(|(_, thing)| thing));
    let gone = less(&changed(false), &changed(true));
    let (given, back) = (summed(full.gives.iter()), summed(done.outs.iter().filter_map(|out| out.carries.as_ref())));
    let many = |all: &[Asset], maker: &TAddr| {
        all.iter().filter(|thing| matches!(thing, Asset::Object { issuer, .. } if issuer == maker)).count()
    };
    let objects = given.iter().all(|thing| match thing {
        Asset::Object { issuer, .. } => many(&back, issuer) >= many(&given, issuer),
        Asset::Token(..) => true,
    });
    let coins = done.outs.iter().try_fold(0u64, |all, out| all.checked_add(out.coins));
    let ours = done.outs.iter().all(|out| out.to == full.back);
    ours && coins >= Some(full.coins) && less(&less(&given, &gone), &back).is_empty() && objects
}

/// Does the call `full` to `to` here, made by `by` in the block at `height`, as often as it takes to name all it comes to.
/// Gives it with that, with what the stores grow by laid and with the most steps it may take, and what it came to, without
/// what came back of the lay.
fn tried(
    (to, by, now): (TAddr, TAddr, (u64, u64)),
    mut full: Full,
    mut ask: impl FnMut(Message) -> io::Result<Message>,
) -> io::Result<(Full, Done)> {
    let (mut contracts, mut programs) = (Contracts::new(), BTreeMap::new());
    (full.lays, full.most) = (MUCH, full::STEPS);
    // One that is put there now is not on the chain yet, and nothing is in its store.
    let new = matches!(full.to, To::New(_));
    let mut lacks = if new { None } else { Some((to, BTreeSet::new())) };
    loop {
        if let Some((at, keys)) = lacks.take().filter(|(at, _)| !(new && *at == to)) {
            let Message::Contract(found) = ask(Message::GetContract(at, keys.clone()))? else {
                return Err(ErrorKind::InvalidData.into());
            };
            let found = found.ok_or_else(|| Error::other(format!("there is no contract at {}", t_text(&at))))?;
            if let Entry::Vacant(place) = programs.entry(found.program) {
                // The machine goes by its hash, so another one is no answer.
                let Message::Program(program) = ask(Message::GetProgram(found.program))? else {
                    return Err(ErrorKind::InvalidData.into());
                };
                place.insert(program);
            }
            let kept = found.kept.into_iter().filter(|(key, _)| keys.contains(key));
            // How long its program is, by the program.
            let long = programs[&found.program].len() as u64;
            let empty = Contract { long, kept: BTreeMap::new(), ..*found };
            contracts.entry(at).or_insert(empty).kept.extend(kept);
        }
        let programs: Vec<Vec<u8>> = programs.values().cloned().collect();
        let (mut done, unnamed) = calls::tried(now, &mut contracts, &programs, &Call { to, by, full: &full })
            .map_err(|_| Error::other("the call cannot be tried on what the node says of the contract"))?;
        let Some((at, key)) = unnamed else {
            // The last coin that comes back is what is left of the lay, which is always some.
            let left = done.outs.pop().filter(|_| done.yes).ok_or_else(|| Error::other("the contract says no"))?;
            full.lays = MUCH - left.coins;
            full.most = (done.steps + done.steps / 4 + MORE).min(full::STEPS);
            full.least = least(&done, full.back)
                .ok_or_else(|| Error::other("the call cannot be tried on what the node says"))?;
            let fits = Full::decode(&mut &full.encode()[..]).as_ref() == Some(&full);
            return if fits { Ok((full, done)) } else { Err(Error::other("no transaction may hold this call")) };
        };
        full.names.entry(at).or_default().extend(key.clone());
        if full.names.len() > full::CONTRACTS || full.names.values().map(BTreeSet::len).sum::<usize>() > full::KEYS {
            return Err(Error::other("the call comes to more than one may name"));
        }
        lacks = Some((at, key.into_iter().collect()));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Viewer;
    use calls::Machine;
    use std::time::Duration;

    const SEED: [u8; 32] = [7; 32];

    /// A program that puts the call's last four words under themselves, and says yes.
    fn program() -> Vec<u8> {
        let last = b"\x20\0\x41\xfc\x07\x6a\x41\x04";
        built(4, b"set", &[&b"\0"[..], last, last, b"\x10\0\x41\x01\x0b"].concat())
    }

    /// How long an object of one byte is, as a contract is given it.
    const BOAT: u8 = 53;

    /// One that asks for what the call's words say, and says yes. It is given things of so many bytes, 119 at most.
    fn parrot(given: u8) -> Vec<u8> {
        let (words, before) = ([0x41, 0x88 + given, 9], [0x41, 0x88 + given, 1]);
        built(2, b"ask", &[&b"\0"[..], &words, b"\x20\0", &before, b"\x6b\x10\0\x41\x01\x0b"].concat())
    }

    /// One that sets a key for each byte of the call's words and 36 more, and says yes.
    fn many() -> Vec<u8> {
        let one = b"\x41\0\x20\0\x36\x02\0\x41\0\x41\x04\x41\0\x41\x04\x10\0";
        let next = b"\x20\0\x41\x01\x6b\x22\0\x0d\0\x0b";
        built(4, b"set", &[&b"\0\x20\0\x41\xe4\0\x6b\x21\0\x03\x40"[..], one, next, b"\x41\x01\x0b"].concat())
    }

    /// One that puts the first four bytes of who calls it under themselves, and says yes.
    fn caller() -> Vec<u8> {
        built(4, b"set", b"\0\x41\xb0\x08\x41\x04\x41\xb0\x08\x41\x04\x10\0\x41\x01\x0b")
    }

    /// One whose `run` calls the chain's function of a name, which takes so many numbers.
    fn built(takes: usize, name: &[u8], run: &[u8]) -> Vec<u8> {
        let part = |id: u8, all: &[u8]| [&[id, u8::try_from(all.len()).unwrap()][..], all].concat();
        let takes =
            [&[2, 0x60, u8::try_from(takes).unwrap()][..], &vec![0x7f; takes], b"\0\x60\x01\x7f\x01\x7f"].concat();
        [
            b"\0asm\x01\0\0\0".to_vec(),
            part(1, &takes),
            part(2, &[&b"\x01\x05chain\x03"[..], name, b"\0\0"].concat()),
            part(3, b"\x02\x01\x01"),
            part(5, b"\x01\x01\x02\x02"),
            part(7, b"\x03\x06memory\x02\0\x05place\0\x01\x03run\0\x02"),
            part(10, &[&b"\x02\x05\0\x41\x80\x08\x0b"[..], &[u8::try_from(run.len()).unwrap()], run].concat()),
        ]
        .concat()
    }

    fn wallet(values: &[u64]) -> Ledger {
        let mut ledger = Ledger::new(Viewer::new(&SEED, 1));
        ledger.t_addrs = [0, 1].map(|index| keys::t_address(&keys::transparent(&SEED, index))).to_vec();
        let coin = |(index, value): (u32, &u64)| Public { tx: [1; 64], index, address: 0, value: *value };
        ledger.public = (0..).zip(values).map(coin).collect();
        ledger.end.height = 9;
        ledger
    }

    fn call(to: To, words: &[u8], coins: u64) -> Calling {
        Calling { by: 0, to, words: words.to_vec(), coins, gives: vec![], from: vec![], payer: None }
    }

    /// What a node with these contracts answers.
    fn node(contracts: &Contracts) -> impl FnMut(Message) -> io::Result<Message> {
        move |asked| {
            Ok(match asked {
                Message::GetContract(at, keys) => Message::Contract(contracts.get(&at).map(|whole| {
                    let kept = whole.kept.clone().into_iter().filter(|(key, _)| keys.contains(key)).collect();
                    Box::new(Contract { kept, ..*whole })
                })),
                Message::GetProgram(which) => {
                    let all = [parrot(0), parrot(BOAT), many(), caller()];
                    Message::Program(all.into_iter().find(|one| full::program(one) == which).unwrap_or_else(program))
                }
                _ => Message::Quiet,
            })
        }
    }

    impl Calling {
        fn made(
            self,
            seed: &Seed,
            ledger: &Ledger,
            ask: impl FnMut(Message) -> io::Result<Message>,
            randomness: [u8; 32],
        ) -> io::Result<(Tx, Done)> {
            let ready = self.ready(ledger, ask)?;
            let (at, done) = (ready.at, ready.done.clone());
            let tx = ready.signed(seed, randomness);
            assert_eq!(tx.contract(), Some(at), "where it was said to be");
            Ok((tx, done))
        }
    }

    /// Does the call of `tx` as the chain would, with what a node has.
    fn does(contracts: &mut Contracts, tx: &Tx) -> Done {
        let full = tx.full.as_ref().unwrap();
        let by = keys::t_address(&keys::transparent(&SEED, 0));
        let call = [Call { to: tx.contract().unwrap(), by, full }];
        Machine::here().does((9, 90), contracts, &[program()], &call).unwrap().0.remove(0)
    }

    #[test]
    fn a_wallet_puts_a_contract_on_the_chain_and_calls_it() {
        let (mut ledger, mut contracts) = (wallet(&[5_000, 90_000_000, 70_000_000]), Contracts::new());
        let home = ledger.t_addrs[0];
        // A larger one at another address, whose key does not make the call.
        ledger.public.push(Public { tx: [1; 64], index: 3, address: 1, value: 95_000_000 });
        let (tx, done) = call(To::New(program()), b"left", 0).made(&SEED, &ledger, node(&contracts), [3; 32]).unwrap();
        assert_eq!(Tx::decode(&tx.encode()).map(|read| read.id()), Some(tx.id()));
        let (at, full) = (tx.contract().unwrap(), tx.full.clone().unwrap());
        assert_eq!((full.names.clone(), full.until), ([(at, [b"left".to_vec()].into())].into(), 9 + UNTIL));
        // Its program and what it keeps lie on a deposit, and nothing is left of it to come back.
        assert_eq!((full.lays, done.outs.len()), (calls::deposit(program().len() as u64 + 8), 0));
        assert!(tx.fee >= tx.floor() && (tx.t_inputs.len(), tx.t_inputs[0].index) == (1, 1), "the largest pays");
        let outs: Vec<_> = tx.t_outputs.iter().map(|out| (out.value, out.t_addr)).collect();
        assert_eq!(outs, [(90_000_000 - full.lays - tx.fee, home)]);
        contracts.clear();
        let new = does(&mut contracts, &tx);
        assert_eq!((new.yes, new.outs, new.steps <= full.most), (true, vec![], true));
        assert_eq!(contracts[&at].kept[&b"left"[..]], b"left");

        let calls = |words: &[u8], coins, contracts: &Contracts| {
            call(To::At(at), words, coins).made(&SEED, &ledger, node(contracts), [3; 32])
        };
        // The same again makes nothing grow, and the coins it is given are the contract's.
        let (tx, _) = calls(b"left", 30_000, &contracts).unwrap();
        assert_eq!(tx.full.as_ref().unwrap().lays, 0);
        assert!(does(&mut contracts, &tx).yes && contracts[&at].coins == 30_000);
        let why = |made: io::Result<(Tx, Done)>| made.err().unwrap().to_string();
        assert_eq!(why(calls(b"\0eft", 0, &contracts)), "the contract says no", "a key of the chain's own");
        assert!(why(calls(b"left", 0, &Contracts::new())).starts_with("there is no contract at "));
        assert!(why(calls(b"left", 200_000_000, &contracts)).starts_with("too little at "));
        assert_eq!(why(calls(b"left", 5, &contracts)), "no transaction may hold this call", "less than a coin");
        ledger.end.height = full::FULL_FROM - 1;
        let early = call(To::At(at), b"left", 0).made(&SEED, &ledger, node(&contracts), [3; 32]);
        assert_eq!(why(early), "this network's blocks do not carry contracts yet");
    }

    #[test]
    fn a_call_is_tried_at_the_time_the_block_will_tell_it() {
        // One that keeps the time it is told under itself, so the call has to name it.
        let clock = built(4, b"set", b"\0\x41\xe8\x08\x41\x08\x41\xe8\x08\x41\x08\x10\0\x41\x01\x0b");
        let mut ledger = wallet(&[90_000_000]);
        let past = [901, 1_501, 1_201, 1_801, 1_101].map(|time| (time, 1)).to_vec();
        ledger.end = chain::End::new([0; 64], 9, 0, (0, (0, 0)), past, [[0; 64]; 2]);
        let ready = call(To::New(clock), b"", 0);
        let (tx, _) = ready.made(&SEED, &ledger, node(&Contracts::new()), [1; 32]).unwrap();
        let named = &tx.full.as_ref().unwrap().names[&tx.contract().unwrap()];
        assert_eq!(*named, [1_201_u64.to_le_bytes().to_vec()].into(), "the middle one, not the last");
    }

    #[test]
    fn a_call_pays_for_its_steps_and_names_so_many_keys() {
        let at = [8; keys::T_ADDR];
        let one = Contract { program: full::program(&many()), long: 0, coins: 0, size: 500, kept: BTreeMap::new() };
        let contracts: Contracts = [(at, one)].into();
        let makes = |values: &[u64], words: &[u8]| {
            let made = call(To::At(at), words, 0).made(&SEED, &wallet(values), node(&contracts), [3; 32]);
            made.map(|(tx, _)| tx).map_err(|why| why.to_string())
        };
        let tx = makes(&[90_000_000], b"").unwrap();
        let (lays, steps) = tx.full.as_ref().map(|full| (full.lays, full.floor())).unwrap();
        assert!(tx.fee == steps && steps > 1_000, "{} for {steps}", tx.fee);
        // A coin that covers its bytes and is a unit short of its steps does not make it alone.
        assert_eq!(makes(&[lays + steps - 1, lays], b"").unwrap().t_inputs.len(), 2);
        let whole = makes(&[lays + steps + 5], b"").unwrap();
        assert_eq!(
            (whole.t_inputs.len(), whole.t_outputs.len(), whole.fee),
            (1, 0, steps + 5),
            "too little for a coin"
        );
        assert_eq!(makes(&[90_000_000], &[1; 28]).unwrap().full.unwrap().names[&at].len(), full::KEYS);
        let why = makes(&[90_000_000], &[1; 29]).err();
        assert_eq!(why.as_deref(), Some("the call comes to more than one may name"));
    }

    /// Two lots of a token and an object at address 1 go to the contract, and the site's coin pays the fee.
    #[test]
    fn a_site_asks_for_a_call_and_its_coin_pays_the_fee() {
        let (mut ledger, at) = (wallet(&[90_000_000]), [5; T_ADDR]);
        let (home, token) = (ledger.t_addrs[1], tx::Token { issuer: [8; T_ADDR], name: [1; 16], places: 0, marks: 0 });
        let boat = Asset::Object { issuer: [8; T_ADDR], marks: 0, data: vec![4] };
        let coin = |index, address| Public { tx: [2; 64], index, address, value: DEPOSIT };
        let oars = |index, address, some| (coin(index, address), Asset::Token(token, some));
        ledger.items = vec![oars(1, 1, 30), oars(2, 1, 50), oars(3, 0, 900), (coin(4, 1), boat.clone()), oars(5, 1, 7)];
        ledger.public.push(Public { value: 500_000, ..coin(6, 1) });
        let theirs = keys::transparent(&[8; 32], 0);
        let payer = Payer {
            coin: ([9; 64], 3),
            value: 1_000_000,
            most: 100_000,
            address: keys::t_address(&theirs),
            calls: false,
        };
        let words = b"left".to_vec();
        let coins = 4 * DEPOSIT;
        let (tokens, objects) = (vec![(60, token)], vec![boat.id()]);
        let asks = login::Call { contract: at, words, coins, tokens, objects, payer: Some(payer) };
        let has = Contract { program: full::program(&caller()), long: 0, coins: 0, size: 500, kept: BTreeMap::new() };
        let echoes = Contract { program: full::program(&parrot(BOAT)), ..has.clone() };
        let contracts = Contracts::from([(at, has), ([6; T_ADDR], echoes)]);
        let makes = |asks: &login::Call| {
            let ready = Calling::asked(asks, 1, &ledger).expect("it holds that").ready(&ledger, node(&contracts))?;
            Ok::<_, Error>(ready.signed(&SEED, [3; 32]))
        };
        let tx = makes(&asks).unwrap();
        assert_eq!(asks.does(&home, &tx), Ok(()), "what a site checks");
        let spent: Vec<_> = tx.t_inputs.iter().map(|input| (input.tx[0], input.index)).collect();
        assert_eq!(
            spent,
            [(2, 6), (2, 2), (2, 1), (2, 4), (9, 3)],
            "the most of the token first, the site's coin last"
        );
        assert_eq!(tx.carried, [(0, Asset::Token(token, 20))]);
        let lays = tx.full.as_ref().unwrap().lays;
        let outs: Vec<_> = tx.t_outputs.iter().map(|out| (out.value, out.t_addr)).collect();
        let left = 500_000 + 3 * DEPOSIT - DEPOSIT - coins - lays;
        assert_eq!(outs, [(DEPOSIT, home), (left, home), (1_000_000 - tx.fee, payer.address)]);
        assert!(tx.fee >= tx.floor() && lays > 0);
        let alone = makes(&login::Call { payer: None, ..asks.clone() }).unwrap();
        assert_eq!((alone.t_inputs.len(), alone.t_outputs.len()), (4, 2));
        assert_eq!(login::Call { payer: None, ..asks.clone() }.does(&home, &alone), Ok(()));

        // The site makes the call: its coin comes first, and the contract is told who calls. It may keep nothing.
        let calls = login::Call { payer: Some(Payer { calls: true, ..payer }), ..asks.clone() };
        assert_eq!(makes(&calls).err().unwrap().to_string(), "the site's call keeps what it is given");
        let calls = login::Call { coins: 0, tokens: vec![], objects: vec![], ..calls };
        let called = makes(&calls).unwrap();
        assert_eq!(calls.does(&home, &called), Ok(()));
        let spent = |tx: &Tx| tx.t_inputs.iter().map(|input| (input.tx[0], input.index)).collect::<Vec<_>>();
        assert_eq!((spent(&called), called.t_outputs.len()), (vec![(9, 3), (2, 6)], 2));
        let gives = [&[0, 0][..], &DEPOSIT.to_le_bytes(), &boat.encode()].concat();
        let calls =
            login::Call { contract: [6; T_ADDR], words: gives, coins: DEPOSIT, objects: vec![boat.id()], ..calls };
        let back = makes(&calls).unwrap();
        assert_eq!((calls.does(&home, &back), spent(&back)), (Ok(()), vec![(9, 3), (2, 4)]));
        assert_eq!(back.full.unwrap().least, (DEPOSIT, vec![boat.clone()]), "in the block too");
        let told = |tx: &Tx| tx.full.as_ref().unwrap().names[&at].last().unwrap().clone();
        assert_eq!([told(&tx), told(&alone), told(&called)], [&home, &home, &payer.address].map(|by| by[..4].to_vec()));
        let own = &called.t_inputs[1];
        assert!(own.authorized_after(&[], &home, &called.id(), 1, 1, true), "each key signs for its own coins");

        let pays = |most| makes(&login::Call { payer: Some(Payer { most, ..payer }), ..asks.clone() }).err();
        assert!(pays(tx.fee).is_none(), "just the fee");
        assert_eq!(pays(tx.fee - 1).unwrap().to_string(), "the site pays less than the fee");
        let holds = |asks: login::Call, ledger: &Ledger| Calling::asked(&asks, 1, ledger).is_some();
        assert!(holds(login::Call { tokens: vec![(87, token)], ..asks.clone() }, &ledger));
        assert!(!holds(login::Call { tokens: vec![(88, token)], ..asks.clone() }, &ledger), "address 0 has more");
        assert!(!holds(login::Call { objects: vec![Asset::Token(token, 30).id()], ..asks.clone() }, &ledger));
        ledger.sent = vec![crate::Sent::of(&tx, 9)];
        assert!(!holds(asks, &ledger), "it waits in another");
    }

    #[test]
    fn a_site_s_call_gives_back_all_it_is_given() {
        let (home, other, maker) = ([1; T_ADDR], [2; T_ADDR], [3; T_ADDR]);
        let oars = |some| Asset::Token(tx::Token { issuer: maker, name: [1; 16], places: 0, marks: 0 }, some);
        let boat = |issuer, number| Asset::Object { issuer, marks: 0, data: vec![number] };
        let own = |number| boat(maker, number);
        let out = |thing: &Asset| calls::Out { to: home, coins: DEPOSIT, carries: Some(thing.clone()) };
        let gives = |gives: &[Asset], outs: Vec<calls::Out>, made: &[(bool, Asset)]| {
            let (coins, least, names) = (gives.len() as u64 * DEPOSIT, (0, vec![]), full::Names::new());
            let (to, gives) = (To::At(maker), gives.to_vec());
            let full = Full { to, words: vec![], coins, lays: 0, gives, back: home, least, until: 9, most: 9, names };
            returned(&full, &Done { yes: true, steps: 1, outs, made: made.to_vec() })
        };
        let rest = calls::Out { to: home, coins: DEPOSIT, carries: None };
        let both = [out(&oars(60)), out(&own(1))];
        assert!(gives(&[], vec![], &[]) && gives(&[oars(60), own(1)], both.to_vec(), &[]));
        assert!(!gives(&[oars(60), own(1)], vec![both[0].clone(), rest.clone()], &[]), "it keeps the object");
        assert!(!gives(&[oars(60), own(1)], vec![out(&oars(59)), both[1].clone()], &[]), "and one of the token");
        assert!(!gives(&[own(1)], vec![calls::Out { coins: DEPOSIT - 1, ..out(&own(1)) }], &[]), "a coin less");
        let to = |to| calls::Out { to, ..rest.clone() };
        assert!(gives(&[], vec![to(home)], &[]) && !gives(&[], vec![to(other)], &[]), "it pays another");

        // What a token's maker destroys is used up, and what it makes again is not.
        let (used, made) = ([(false, oars(60))], |some| (true, oars(some)));
        assert!(gives(&[oars(60)], vec![rest.clone()], &used));
        assert!(!gives(&[oars(61)], vec![rest.clone()], &used));
        assert!(gives(&[oars(60)], vec![out(&oars(20))], &[used[0].clone(), made(20)]));
        assert!(!gives(&[oars(60)], vec![out(&oars(19))], &[used[0].clone(), made(20)]));

        // An object's maker may give another for it, no other contract may, and nobody none.
        let new = [(false, own(1)), (true, own(2))];
        assert!(gives(&[own(1)], vec![out(&own(2))], &new));
        assert!(!gives(&[own(1)], vec![out(&own(2))], &[]), "one it had, and it has the first now");
        assert!(!gives(&[own(1)], vec![rest], &new[..1]), "none");
        assert!(!gives(&[own(1)], vec![out(&boat(other, 2))], &new[..1]), "another maker's");
        let two = [(false, own(1)), (false, own(3)), (true, own(2))];
        assert!(!gives(&[own(1), own(3)], vec![out(&own(2)), out(&oars(1))], &two), "one for two");
    }

    #[test]
    fn a_call_whose_fee_a_site_pays_takes_the_fewest_coins_that_cover_it() {
        let coin = |(index, value): (u32, u64)| Public { tx: [1; 64], index, address: 0, value };
        let loose: Vec<_> = (0..).zip([30_000, 70_000, 5_000]).map(coin).collect();
        let takes = |held, takes| Some(covers(&loose, held, takes)?.iter().map(|coin| coin.value).collect::<Vec<_>>());
        assert_eq!(takes(0, 0), Some(vec![70_000]), "the caller's coin comes first, so there is one");
        assert_eq!(takes(20_000, 20_000), Some(vec![]));
        assert_eq!(takes(0, 70_000), Some(vec![70_000]));
        assert_eq!(takes(0, 69_999), Some(vec![70_000, 30_000]), "less than a coin may be left with no one");
        assert_eq!(takes(0, 105_000), Some(vec![70_000, 30_000, 5_000]));
        assert_eq!([takes(0, 104_999), takes(0, 105_001)], [None, None]);
    }

    #[test]
    fn a_call_says_the_least_that_has_to_come_back() {
        let at = [5; 48];
        let has =
            Contract { program: full::program(&parrot(0)), long: 0, coins: 50_000, size: 90, kept: BTreeMap::new() };
        let contracts = Contracts::from([(at, has)]);
        let pays = [&[0, 0][..], &20_000u64.to_le_bytes()].concat();
        let mut ready = call(To::At(at), &pays, 5_000).ready(&wallet(&[90_000_000]), node(&contracts)).unwrap();
        let least = ready.tx.full.as_ref().unwrap().least.clone();
        assert_eq!((ready.done.outs.len(), least, ready.beside().count()), (1, (19_800, vec![]), 0));
        // What else came, but for what went to another.
        let boat = |number| Asset::Object { issuer: at, marks: 0, data: vec![number] };
        let home = ready.done.outs[0].to;
        let out = |to, number| calls::Out { to, coins: 10_000, carries: Some(boat(number)) };
        ready.done.outs = vec![out(home, 1), out(home, 2), out(at, 3)];
        ready.tx.full.as_mut().unwrap().least.1 = vec![boat(1)];
        assert_eq!(ready.beside().collect::<Vec<_>>(), [&boat(2)]);
    }

    #[test]
    fn a_wallet_asks_for_a_hundredth_less_than_came_here_and_for_no_object_that_is_made() {
        let (home, other, issuer) = ([1; 48], [2; 48], [3; 48]);
        let token = |marks| tx::Token { issuer, name: [0; 16], marks, places: 0 };
        let oars = |marks, amount| Asset::Token(token(marks), amount);
        let boat = |number| Asset::Object { issuer, marks: 0, data: vec![number] };
        let out = |to, coins, carries| calls::Out { to, coins, carries };
        let outs = vec![
            out(home, 10_000, Some(oars(0, 1_000))),
            out(home, 10_050, Some(oars(0, 234))),
            out(home, 10_000, Some(oars(1, 99))),
            out(other, 90_000, Some(oars(0, 5_000))),
            out(home, 10_000, Some(boat(1))),
            out(home, 10_000, Some(boat(2))),
        ];
        let made = vec![(true, boat(2)), (false, boat(1)), (true, oars(0, 5_000))];
        let done = Done { yes: true, steps: 1, outs, made };
        assert_eq!(least(&done, home), Some((49_550, vec![boat(1), oars(0, 1_222), oars(1, 99)])));
        // Coins past any number came only from a node that lies about what contracts have.
        let much = vec![out(home, u64::MAX / 2 + 1, None), out(home, u64::MAX / 2 + 1, None)];
        assert_eq!(least(&Done { outs: much, ..done.clone() }, home), None);
        assert_eq!(least(&Done { outs: vec![], ..done }, home), Some((0, vec![])));
    }

    #[test]
    fn a_call_pays_for_its_program_by_the_program_and_not_by_the_node_s_word() {
        let steps = |long| {
            let one = Contract { program: full::program(&program()), long, coins: 0, size: 500, kept: BTreeMap::new() };
            let contracts: Contracts = [([8; keys::T_ADDR], one)].into();
            let calls = call(To::At([8; keys::T_ADDR]), b"left", 0);
            let ready = calls.ready(&wallet(&[90_000_000]), node(&contracts)).unwrap();
            (ready.done.steps, ready.tx.full.unwrap().most)
        };
        let (took, most) = steps(program().len() as u64);
        assert!(took >= full::NAME + program().len() as u64 * full::READ && most > took);
        assert_eq!([0, 1_000_000].map(steps), [(took, most); 2]);
    }

    #[test]
    fn a_node_that_is_slow_is_asked_no_more_once_the_time_is_over() {
        let (ledger, contracts) = (wallet(&[90_000_000]), Contracts::new());
        let puts = |end| call(To::New(program()), b"left", 0).ready(&ledger, within(end, node(&contracts))).is_ok();
        let one = Contract { program: full::program(&program()), long: 0, coins: 0, size: 500, kept: BTreeMap::new() };
        let there: Contracts = [([8; keys::T_ADDR], one)].into();
        let calls = |end| {
            let ready = call(To::At([8; keys::T_ADDR]), b"left", 0).ready(&ledger, within(end, node(&there)));
            ready.map(drop).map_err(|e| e.kind())
        };
        let now = Instant::now();
        assert!(puts(now), "it asks nothing");
        assert_eq!((calls(now), calls(now + Duration::from_secs(60))), (Err(ErrorKind::TimedOut), Ok(())));
    }

    #[test]
    fn a_node_that_answers_with_something_else_makes_no_call() {
        let ledger = wallet(&[90_000_000]);
        let one = Contract { program: full::program(&program()), long: 0, coins: 0, size: 500, kept: BTreeMap::new() };
        let contracts: Contracts = [([8; keys::T_ADDR], one)].into();
        let makes = |ask: &mut dyn FnMut(Message) -> io::Result<Message>| {
            call(To::At([8; keys::T_ADDR]), b"left", 0).made(&SEED, &ledger, ask, [3; 32]).is_ok()
        };
        assert!(makes(&mut node(&contracts)));
        assert!(!makes(&mut |_| Ok(Message::Quiet)));
        // Another program than the contract's, though it would say yes.
        let one = Contract { program: full::program(&parrot(0)), long: 0, coins: 0, size: 500, kept: BTreeMap::new() };
        let contracts: Contracts = [([8; keys::T_ADDR], one)].into();
        assert!(!makes(&mut |asked| match asked {
            Message::GetProgram(_) => Ok(Message::Program(program())),
            asked => node(&contracts)(asked),
        }));
    }

    #[test]
    fn a_block_that_tells_of_more_calls_than_it_has_or_of_fewer_is_not_read() {
        let puts = call(To::New(program()), b"left", 0);
        let (tx, done) = puts.made(&SEED, &wallet(&[90_000_000]), node(&Contracts::new()), [3; 32]).unwrap();
        let mut block = state::genesis();
        block.txs = vec![tx];
        let read = |ends: usize| {
            block.results = calls::results(&vec![done.clone(); ends], &Contracts::new());
            crate::public::came(&block).map(|came| came.len())
        };
        assert_eq!([0, 1, 2].map(read), [None, Some(1), None]);
    }

    #[test]
    fn what_is_left_of_a_token_that_is_given_stays_the_wallet_s() {
        let (mut ledger, at) = (wallet(&[90_000_000]), [8; keys::T_ADDR]);
        let shells =
            |amount| Asset::Token(tx::Token { issuer: [5; keys::T_ADDR], name: [1; 16], marks: 0, places: 0 }, amount);
        let held = (Public { tx: [2; 64], index: 4, address: 1, value: 2 * DEPOSIT }, shells(10));
        ledger.items = vec![held.clone()];
        let one = Contract { program: full::program(&program()), long: 0, coins: 0, size: 500, kept: BTreeMap::new() };
        let contracts: Contracts = [(at, one)].into();
        let gives = |amounts: &[u64], coins| {
            let (gives, from) = (amounts.iter().copied().map(shells).collect(), vec![held.clone()]);
            let to = To::At(at);
            let calling = Calling { by: 0, to, words: b"left".to_vec(), coins, gives, from, payer: None };
            calling.made(&SEED, &ledger, node(&contracts), [3; 32]).map(|(tx, _)| tx)
        };
        let tx = gives(&[6], DEPOSIT).unwrap();
        assert_eq!(Tx::decode(&tx.encode()).map(|read| read.id()), Some(tx.id()));
        assert_eq!((tx.t_outputs[0].value, &tx.carried), (DEPOSIT, &vec![(0, shells(4))]));
        assert_eq!(tx.t_inputs.iter().map(|input| input.tx[0]).collect::<Vec<_>>(), [1, 2], "address 0 calls");
        let named: Vec<_> = tx.full.as_ref().unwrap().names[&at].iter().collect();
        assert_eq!(named, [&calls::thing(&shells(1)), &b"left".to_vec()]);
        assert_eq!(gives(&[2, 5], 2 * DEPOSIT).unwrap().carried, [(0, shells(3))], "given in two parts");
        assert_eq!(gives(&[10], DEPOSIT).unwrap().carried, []);
        assert!(gives(&[6], DEPOSIT - 1).is_err(), "nothing lies on it");
        let token = tx::Token { issuer: [5; T_ADDR], name: [1; 16], marks: tx::PUBLIC_ONLY | FREEZABLE, places: 0 };
        let gives = vec![Asset::Token(token, 6)];
        let calling =
            Calling { by: 0, to: To::At(at), words: vec![], coins: DEPOSIT, gives, from: vec![], payer: None };
        let why = calling.ready(&ledger, node(&contracts)).err().unwrap().to_string();
        assert_eq!(why, "a token its issuer can freeze is not given to a contract");
    }
}
