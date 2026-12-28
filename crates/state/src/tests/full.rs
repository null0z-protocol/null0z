//! Full contracts in blocks: put on the chain, called, refused and taken off again.

use super::*;
use calls::{Contract, deposit, thing};
use std::process::Command;
use tx::{DEPOSIT, FULL_FROM, Full, LEAST, To, full};

/// A program that does what its words say, one thing after another: each is how long it is, how long its key is, and the
/// bytes, which it keeps as a value under that key or, without a key, asks the chain for. The last four bytes say where
/// the first begins.
fn parrot() -> Vec<u8> {
    let run = [
        &b"\x01\x03\x7f\x20\0\x41\x04\x6b\x28\0\x80\x08\x21\x01"[..], // at = the last word
        b"\x03\x40\x20\x01\x20\0\x41\x04\x6b\x49\x04\x40",            // while at < long - 4
        b"\x20\x01\x28\0\x80\x08\x21\x02\x20\x01\x28\0\x84\x08\x21\x03", // its length and its key's
        b"\x20\x03\x04\x40\x20\x01\x41\x88\x08\x6a\x20\x03",          // with a key: the key,
        b"\x20\x01\x41\x88\x08\x6a\x20\x03\x6a\x20\x02\x20\x03\x6b\x10\0", // and the value behind it
        b"\x05\x20\x01\x41\x88\x08\x6a\x20\x02\x10\x01\x0b",          // without: ask for all of it
        b"\x20\x01\x20\x02\x6a\x41\x08\x6a\x21\x01\x0c\x01\x0b\x0b\x41\x01\x0b", // the next; at the end, yes
    ]
    .concat();
    let types = b"\x03\x60\x04\x7f\x7f\x7f\x7f\0\x60\x02\x7f\x7f\0\x60\x01\x7f\x01\x7f";
    program(types, b"\x02\x05chain\x03set\0\0\x05chain\x03ask\0\x01", &run)
}

/// A program that keeps the chance of a block, or zeros if it finds none, and the height and the time it is told. Its words are
/// the block's key and the two keys to keep them under, of 2 bytes each.
fn clock() -> Vec<u8> {
    let run = [
        &b"\0\x41\x88\x09\x41\x09\x41\x80\x20\x41\xc0\0\x10\0\x1a"[..], // the chance to another place
        b"\x41\x91\x09\x41\x02\x41\x80\x20\x41\xc0\0\x10\x01",          // kept from there
        b"\x41\x93\x09\x41\x02\x41\xe0\x08\x41\x10\x10\x01\x41\x01\x0b", // and the numbers from the words
    ]
    .concat();
    reader(&run)
}

/// A program that keeps the chance of a block, or zeros if it finds none, and says yes if that is as long as it is
/// told: so it can be put on the chain while there is none and then ask for one. Its words are the block's key, the key
/// to keep it under, of 2 bytes, and how long it is to be, the most there is for none.
pub(super) fn draws() -> Vec<u8> {
    let run = [
        &b"\0\x41\x88\x09\x41\x09\x41\x80\x20\x41\xc0\0\x10\0"[..], // the chance to another place
        b"\x41\x91\x09\x41\x02\x41\x80\x20\x41\xc0\0\x10\x01",      // kept from there
        b"\x41\x93\x09\x28\0\0\x46\x0b",                            // and how long it was against the words
    ]
    .concat();
    reader(&run)
}

/// A program of these steps that may read what is kept and keep more.
fn reader(run: &[u8]) -> Vec<u8> {
    let types = b"\x03\x60\x04\x7f\x7f\x7f\x7f\x01\x7f\x60\x04\x7f\x7f\x7f\x7f\0\x60\x01\x7f\x01\x7f";
    program(types, b"\x02\x05chain\x03get\0\0\x05chain\x03set\0\x01", run)
}

/// A program that has its words put at 1,024 and runs these steps, with two things of the chain's before its own.
fn program(types: &[u8], chain: &[u8], run: &[u8]) -> Vec<u8> {
    let part = |id: u8, all: &[u8]| {
        let long = u32::try_from(all.len()).unwrap();
        assert!(long < 128 * 128);
        [&[id, long.to_le_bytes()[0] | 128, u8::try_from(long >> 7).unwrap()], all].concat()
    };
    let body = |steps: &[u8]| [&[u8::try_from(steps.len()).unwrap()], steps].concat();
    [
        b"\0asm\x01\0\0\0".to_vec(),
        part(1, types),
        part(2, chain),
        part(3, b"\x02\x02\x02"),
        part(5, b"\x01\x01\x02\x02"),
        part(7, b"\x03\x06memory\x02\0\x05place\0\x02\x03run\0\x03"),
        part(10, &[&[2][..], &body(b"\0\x41\x80\x08\x0b"), &body(run)].concat()),
    ]
    .concat()
}

/// The words that have the program do these, where the call gives so many bytes of tokens and objects.
fn words(does: &[Vec<u8>], gives: &[Asset]) -> Vec<u8> {
    let long = gives.iter().map(|thing| thing.encode().len()).sum::<usize>();
    [does.concat(), u32::try_from(136 + long).unwrap().to_le_bytes().to_vec()].concat()
}

fn does(key: &[u8], bytes: &[u8]) -> Vec<u8> {
    let long = |n: usize| u32::try_from(n).unwrap().to_le_bytes();
    [&long(key.len() + bytes.len())[..], &long(key.len()), key, bytes].concat()
}

/// Has the contract pay `to`.
fn paid(to: TAddr, coins: u64, carries: Option<&Asset>) -> Vec<u8> {
    let carries = carries.map_or(vec![], Asset::encode);
    does(b"", &[&[0, 1][..], &to, &coins.to_le_bytes(), &carries].concat())
}

/// Has the contract make a thing and pay it to `to`, in one.
fn issued(to: TAddr, coins: u64, thing: &Asset) -> Vec<u8> {
    does(b"", &[&[4, 1][..], &to, &coins.to_le_bytes(), &thing.encode()].concat())
}

/// A call of [`clock`] for the chance of the block at `height`.
fn clocks(to: To, at: TAddr, height: u64) -> Full {
    let key = [&[0][..], &height.to_le_bytes()].concat();
    let words = [&key[..], b"id", b"at"].concat();
    Full { to, words, names: [(at, [key, b"id".to_vec(), b"at".to_vec()].into())].into(), ..asking(at, &[], 0) }
}

/// A call of [`draws`] for the chance of `height`, which says yes if there is one, or if there is `none` yet.
pub(super) fn drawing(to: To, at: TAddr, height: u64, none: bool) -> Full {
    let (key, long) = ([&[0][..], &height.to_le_bytes()].concat(), if none { u32::MAX } else { 64 });
    let words = [&key[..], b"id", &long.to_le_bytes()].concat();
    Full { to, words, names: [(at, [key, b"id".to_vec()].into())].into(), ..asking(at, &[], 0) }
}

fn token(issuer: TAddr) -> Token {
    Token { issuer, name: [5; 16], marks: 0, places: 0 }
}

fn ann() -> TAddr {
    keys::t_address(t_keys(0))
}

pub(super) const COINS: u64 = 10_000_000;

/// A chain with so many coins for each of address 0's outputs, and the transaction that has them.
fn rich(outputs: usize) -> (State, Digest) {
    let mut state = State::default();
    grow(&mut state, PAID);
    let tx = unshield(&state, 1, (0..outputs).map(|_| pays(COINS, 0)).collect(), 5);
    let id = tx.id();
    taken(&mut state, vec![tx]);
    (state, id)
}

/// Address 0's call with one of its outputs of [`COINS`], the rest of them back in output 0.
pub(super) fn call(state: &State, from: (Digest, u32), full: Full) -> Tx {
    let rest = COINS - full.coins - full.lays - 5;
    calls_with(0, state, &[from], full, vec![pays(rest, 0)])
}

fn calls_with(who: usize, state: &State, from: &[(Digest, u32)], full: Full, outs: Vec<tx::TOutput>) -> Tx {
    let mut tx = pay_as(who, state, from, outs, 5);
    tx.full = Some(full);
    sign(&mut tx, t_keys(who));
    tx
}

/// A call that has the contract at `to` do this. It names `key` and the token of the contract.
fn asking(to: TAddr, does: &[Vec<u8>], coins: u64) -> Full {
    let keys = [b"key".to_vec(), thing(&Asset::Token(token(to), 1))].into();
    Full {
        to: To::At(to),
        words: words(does, &[]),
        coins,
        lays: 2 * DEPOSIT,
        gives: vec![],
        back: ann(),
        least: (0, vec![]),
        until: 1_000,
        most: 5_000_000,
        names: [(to, keys)].into(),
    }
}

/// The first call of a new contract that spends `from`, and the contract's address.
fn puts(from: (Digest, u32), does: &[Vec<u8>], coins: u64) -> (Full, TAddr) {
    let at = keys::t_full(&full::program(&parrot()), &from.0, from.1);
    (Full { to: To::New(parrot()), ..asking(at, does, coins) }, at)
}

/// Takes the transaction in with all that must hold after a block ([`taken`]), and gives its ID.
fn step(state: &mut State, tx: &Tx) -> Digest {
    taken(state, vec![copy(tx)]);
    tx.id()
}

#[test]
fn a_contract_is_put_on_the_chain_called_and_what_it_pays_can_be_spent() {
    if !(FULL_FROM..).contains(&PAID) {
        return; // not on a network where they have yet to begin
    }
    let (mut state, coins) = rich(4);
    let (first, at) = puts((coins, 0), &[does(b"key", b"one")], 50_000);
    let tx = call(&state, (coins, 0), first);
    let put = step(&mut state, &tx);
    let size = (parrot().len() + 6) as u64;
    let long = parrot().len() as u64;
    let is = |coins, size, kept| Contract { program: full::program(&parrot()), long, coins, size, kept };
    assert_eq!(state.contract(&at), Some(&is(50_000, size, [(b"key".to_vec(), b"one".to_vec())].into())));
    assert_eq!(state.unspent(&put, 1), Some((2 * DEPOSIT - deposit(size), ann())), "what it does not need comes back");

    // It makes 500 of its token and pays 200 of them to address 1, on 20,000 coins.
    let some = |n| Asset::Token(token(at), n);
    let makes = does(b"", &[&[1][..], &some(500).encode()].concat());
    let bob = keys::t_address(t_keys(1));
    let asks = asking(at, &[makes, paid(bob, 20_000, Some(&some(200)))], 7_000);
    let tx = call(&state, (coins, 1), asks);
    let made = step(&mut state, &tx);
    assert_eq!((state.supply(&token(at)), state.contract(&at).unwrap().coins), (500, 37_000));
    assert_eq!((state.unspent(&made, 1), state.carried(&made, 1)), (Some((20_000, bob)), Some(&some(200))));
    assert_eq!(state.contract(&at).unwrap().kept[&thing(&some(1))], 300u64.to_le_bytes());

    // Address 1 gives them back in a call that has all of them destroyed.
    let destroys = does(b"", &[&[2][..], &some(500).encode()].concat());
    let gives = vec![some(200)];
    let asks = asking(at, &[], 19_995);
    let asks = Full { words: words(&[destroys], &gives), gives, lays: 0, back: bob, ..asks };
    let less = Full { gives: vec![some(199)], ..asks.clone() };
    let tx = |state: &State, full| calls_with(1, state, &[(made, 1)], full, vec![]);
    assert_eq!(refusal(&state, tx(&state, less)), Some(Reject::Asset), "what it holds is all accounted for");
    let ended = tx(&state, asks);
    step(&mut state, &ended);
    let has = state.contract(&at).unwrap();
    assert_eq!((state.supply(&token(at)), has.kept.len(), has.size), (0, 1, size));

    // The same program again is another contract.
    let (second, other) = puts((coins, 2), &[], 0);
    let tx = call(&state, (coins, 2), second);
    step(&mut state, &tx);
    assert!(other != at && state.contract(&other).is_some());

    // One that names nothing finds the contract it is to all the same.
    let bare = Full { names: full::Names::new(), ..asking(other, &[], 6_000) };
    let tx = call(&state, (coins, 3), bare);
    step(&mut state, &tx);
    assert_eq!(state.contract(&other).unwrap().coins, 6_000);
}

#[test]
fn a_program_is_told_the_time_and_finds_a_block_that_is_deep_enough() {
    if !(FULL_FROM..).contains(&PAID) {
        return; // not on a network where they have yet to begin
    }
    let (mut state, coins) = rich(4);
    let (chance, last) = (contract::chance(&state.tip()), state.height() - 1);
    grow(&mut state, 5);
    let at = keys::t_full(&full::program(&clock()), &coins, 0);
    let mut keeps = |to, index, found: Digest| {
        let height = state.height();
        let tx = call(&state, (coins, index), clocks(to, at, last));
        step(&mut state, &tx);
        // The middle one of the last eleven times.
        let now = [height, time(height - 6)].map(u64::to_le_bytes).concat();
        let kept: BTreeMap<_, _> = [(b"id".to_vec(), found.to_vec()), (b"at".to_vec(), now)].into();
        let long = clock().len() as u64;
        let is = Contract { program: full::program(&clock()), long, coins: 0, size: long + 84, kept };
        assert_eq!(state.contract(&at), Some(&is), "the block is no part of what it keeps");
    };
    keeps(To::New(clock()), 0, [0; 64]);
    keeps(To::At(at), 1, chance);
}

#[test]
fn the_time_a_program_is_told_never_falls_and_is_the_one_a_wallet_reckons() {
    let told = State::time;
    // As the wallet has it: from the headers alone.
    let reckoned = |headers: &[Header]| {
        let past = headers.iter().rev().take(chain::MEDIAN_OF).rev().map(|h| (h.time, h.difficulty)).collect();
        chain::End::new([0; 64], headers.len() as u64, 0, (0, (0, 0)), past, [[0; 64]; 2]).told()
    };
    let mines = |state: &mut State, headers: &mut Vec<Header>, late: bool| {
        let mut b = block(state, vec![]);
        let last = headers.last().map_or(chain::GENESIS_TIME, |h: &Header| h.time);
        b.header.time = if late { last + 3 * chain::TARGET } else { told(state) + 1 };
        b.header.difficulty = state.difficulty(b.header.time);
        let (before, was) = (told(state), headers.len());
        let undo = state.apply(&b, &WORK, b.header.time, |_| true, &Machine::here()).unwrap();
        headers.push(b.header);
        assert!(told(state) >= before && told(state) == reckoned(headers), "after block {was}");
        undo
    };
    let (mut state, mut headers) = (State::default(), vec![]);
    // Up and down from the first block on, then eight blocks taken back for eight of another chain.
    (0..20).for_each(|at| drop(mines(&mut state, &mut headers, at % 3 != 1)));
    assert!(headers.windows(2).any(|two| two[1].time < two[0].time));
    let (parted, had) = (state.clone(), told(&state));
    for early in [2, 3] {
        let undos: Vec<_> = (0..8).map(|at| mines(&mut state, &mut headers, at % early != 0)).collect();
        for undo in undos.into_iter().rev() {
            headers.pop();
            state.undo(undo);
            assert_eq!(told(&state), reckoned(&headers));
        }
        assert!(state == parted && told(&state) == had);
    }
}

#[test]
fn a_program_finds_the_old_block_of_the_chain_it_is_on() {
    if !(FULL_FROM..).contains(&PAID) {
        return;
    }
    let (mut state, coins) = rich(2);
    let (at, old) = (keys::t_full(&full::program(&clock()), &coins, 0), state.height() + 1);
    let tx = call(&state, (coins, 0), clocks(To::New(clock()), at, old));
    step(&mut state, &tx);
    let asks = call(&state, (coins, 1), clocks(To::At(at), at, old));
    let before = state.clone();
    // The same call on two chains that part at the block it asks for, the first of them taken back for the second.
    let chances = [1, 2].map(|nonce| {
        let mut undos = vec![];
        let mut mines = |state: &mut State, b: &Block| {
            undos.push(state.apply(b, &WORK, b.header.time, |_| true, &Machine::here()).unwrap());
        };
        let mut b = block(&state, vec![]);
        b.header.nonce = nonce;
        let chance = contract::chance(&b.header.id());
        mines(&mut state, &b);
        for _ in 1..contract::BURIED {
            let b = block(&state, vec![]);
            mines(&mut state, &b);
        }
        let b = block(&state, vec![copy(&asks)]);
        mines(&mut state, &b);
        assert_eq!(state.contract(&at).unwrap().kept[&b"id"[..]], chance);
        while let Some(undo) = undos.pop() {
            state.undo(undo);
        }
        assert!(state == before);
        chance
    });
    assert_ne!(chances[0], chances[1]);
}

#[test]
fn a_block_that_is_not_deep_enough_is_found_by_no_program() {
    if !(FULL_FROM..).contains(&PAID) {
        return; // not on a network where they have yet to begin
    }
    let (mut state, coins) = rich(1);
    let (first, at) = puts((coins, 0), &[], 50_000);
    let tx = call(&state, (coins, 0), first);
    step(&mut state, &tx);
    let (chance, last) = (contract::chance(&state.tip()), state.height() - 1);
    let key = [&[0][..], &last.to_le_bytes()].concat();
    let finds = |state: &State| state.finds(&at, &[key.clone()].into()).unwrap().kept.remove(&key);
    grow(&mut state, 4);
    assert_eq!(finds(&state), None);
    grow(&mut state, 1);
    assert_eq!(finds(&state), Some(chance.to_vec()));
}

#[test]
fn a_call_that_is_a_no_changes_nothing_and_gives_back_what_it_was_given() {
    if !(FULL_FROM..).contains(&PAID) {
        return;
    }
    let (mut state, coins) = rich(3);
    let (first, at) = puts((coins, 0), &[], 20_000);
    let tx = call(&state, (coins, 0), first);
    step(&mut state, &tx);
    let before = state.contract(&at).cloned();
    let asks = asking(at, &[does(b"key", b"new"), paid(ann(), 20_000 + 7_001, None)], 7_000);
    let tx = call(&state, (coins, 1), asks);
    let no = step(&mut state, &tx);
    assert_eq!(state.contract(&at).cloned(), before);
    assert_eq!(state.unspent(&no, 1), Some((7_000 + 2 * DEPOSIT, ann())));
    // One that never was a yes is not there, nor is its program.
    let new = [parrot(), b"\0\x02\x01x".to_vec()].concat();
    let which = full::program(&new);
    let other = keys::t_full(&which, &coins, 2);
    let first = |does: &[Vec<u8>]| Full { to: To::New(new.clone()), ..asking(other, does, 20_000) };
    let mut yes = state.clone();
    let tx = call(&state, (coins, 2), first(&[paid(ann(), 1_000_000, None)]));
    step(&mut state, &tx);
    assert!(state.contract(&other).is_none() && state.program(&which).is_none());
    let tx = call(&yes, (coins, 2), first(&[]));
    step(&mut yes, &tx);
    assert!(yes.contract(&other).is_some() && yes.program(&which).is_some());
}

#[test]
fn a_block_s_calls_are_done_one_after_another_and_taken_back_together() {
    if !(FULL_FROM..).contains(&PAID) {
        return;
    }
    let (mut state, coins) = rich(4);
    let (first, at) = puts((coins, 0), &[does(b"key", b"none")], 5_000);
    let tx = call(&state, (coins, 0), first);
    step(&mut state, &tx);
    // Only with what the first one gives can the second be paid.
    let pays_out = paid(ann(), 9_000, None);
    let one = call(&state, (coins, 1), asking(at, &[does(b"key", b"one")], 5_000));
    let two = call(&state, (coins, 2), asking(at, &[does(b"key", b"two"), pays_out], 0));
    let (first, second) = (one.id(), two.id());
    let mut other = state.clone();
    taken(&mut state, vec![copy(&one), copy(&two)]);
    let has = state.contract(&at).unwrap();
    assert_eq!((has.coins, &has.kept[&b"key"[..]][..]), (1_000, &b"two"[..]));
    assert_eq!((state.unspent(&second, 1), state.unspent(&second, 2)), {
        (Some((9_000, ann())), Some((2 * DEPOSIT, ann())))
    });
    taken(&mut other, vec![two, one]);
    assert_eq!((other.contract(&at).unwrap().coins, other.unspent(&second, 2)), (10_000, None), "the other way round");
    assert!(other.unspent(&first, 1).is_some());
}

#[test]
fn two_calls_alike_in_one_block_make_two_coins_and_both_can_be_spent() {
    if !(FULL_FROM..).contains(&PAID) {
        return;
    }
    let (mut state, coins) = rich(3);
    let (first, at) = puts((coins, 0), &[], 0);
    let tx = call(&state, (coins, 0), first);
    step(&mut state, &tx);
    let sail = Asset::Object { issuer: at, marks: 0, data: b"a sail".to_vec() };
    let makes = || asking(at, &[issued(ann(), DEPOSIT, &sail)], DEPOSIT);
    let txs = [1, 2].map(|from| call(&state, (coins, from), makes()));
    let made = txs.each_ref().map(|tx| (tx.id(), 1));
    taken(&mut state, txs.into());
    assert_ne!(made[0], made[1]);
    for (id, index) in made {
        assert_eq!((state.unspent(&id, index), state.carried(&id, index)), (Some((DEPOSIT, ann())), Some(&sail)));
    }
    let mut tx = pay(&state, &[made[0], made[1], (made[0].0, 0)], vec![pays(DEPOSIT, 1), pays(DEPOSIT, 1)], 1_000);
    let rest = COINS - 3 * DEPOSIT - 5 - 1_000;
    tx.t_outputs.push(pays(rest, 0));
    tx.carried = vec![(0, sail.clone()), (1, sail.clone())];
    sign(&mut tx, t_keys(0));
    let id = step(&mut state, &tx);
    assert_eq!([0, 1].map(|index| state.carried(&id, index)), [Some(&sail); 2]);
}

#[test]
fn another_person_s_coin_may_pay_a_call_s_fee() {
    if !(FULL_FROM..).contains(&PAID) {
        return;
    }
    let (mut state, coins) = rich(3);
    let (first, at) = puts((coins, 0), &[], 0);
    let tx = call(&state, (coins, 0), first);
    step(&mut state, &tx);
    let paid = pay(&state, &[(coins, 1)], vec![pays(COINS - 5, 1)], 5);
    let theirs = step(&mut state, &paid);
    // Address 0 brings its coin and has all of it back; address 1's is less by the fee.
    let outs = vec![pays(COINS - 2 * DEPOSIT, 0), pays(COINS - 5 - 1_000, 1)];
    let mut tx = calls_with(0, &state, &[(coins, 2)], asking(at, &[does(b"key", b"play")], 0), outs);
    tx.t_inputs.extend(pay_as(1, &state, &[(theirs, 0)], vec![], 0).t_inputs);
    tx.fee = 1_000;
    sign(&mut tx, t_keys(0));
    assert_eq!(refusal(&state, copy(&tx)), Some(Reject::Signature), "each signs for its own");
    tx.t_inputs[1].signature = keys::t_sign(t_keys(1), &tx.id(), [4; 32]).into();
    let grown = deposit((parrot().len() + 7) as u64) - deposit(parrot().len() as u64);
    let id = step(&mut state, &tx);
    assert_eq!(state.contract(&at).unwrap().kept[&b"key"[..]], b"play");
    assert_eq!(state.unspent(&id, 2), Some((2 * DEPOSIT - grown, ann())));
}

#[test]
fn a_call_that_cannot_be_in_the_next_block_is_refused_and_no_program_is_run() {
    if !(FULL_FROM..).contains(&PAID) {
        return;
    }
    let (mut state, coins) = rich(3);
    let (first, at) = puts((coins, 0), &[], 20_000);
    let tx = call(&state, (coins, 0), first);
    step(&mut state, &tx);
    let good = asking(at, &[], 5_000);
    let now = state.height();
    for (full, why) in [
        (good.clone(), None),
        (Full { until: now, ..good.clone() }, None),
        (Full { until: now - 1, ..good.clone() }, Some(Reject::Late)),
        (Full { back: at, ..good.clone() }, Some(Reject::Contract)),
        (Full { to: To::At([3; 48]), ..good.clone() }, Some(Reject::Contract)),
        (Full { gives: vec![Asset::Token(token(at), 1)], ..good.clone() }, Some(Reject::Asset)),
    ] {
        assert_eq!(refusal(&state, call(&state, (coins, 1), full)), why);
    }
    let mut spends_nothing = call(&state, (coins, 1), Full { coins: 0, lays: 0, ..good.clone() });
    (spends_nothing.t_inputs, spends_nothing.t_outputs, spends_nothing.fee) = (vec![], vec![], 0);
    assert!(refusal(&state, spends_nothing).is_some(), "nobody makes it");
    let sent =
        pay(&state, &[(coins, 1)], vec![pays(COINS - LEAST - 5, 0), tx::TOutput { value: LEAST, t_addr: at }], 5);
    assert_eq!(refusal(&state, sent), Some(Reject::Contract), "a sum gets there only with a call");
    let mut short = call(&state, (coins, 1), good.clone());
    short.t_outputs[0].value += 1;
    sign(&mut short, t_keys(0));
    assert_eq!(refusal(&state, short), Some(Reject::Balance));
    let tx = call(&state, (coins, 1), good);
    assert!(!state.stands(&tx), "no relay signs for one that has a last block");

    // A block says what its calls came to, and nothing else.
    let mut wrong = block(&state, vec![copy(&tx)]);
    assert_eq!(calls::ended(&wrong.results).unwrap().len(), 1);
    assert!(Block::decode(&wrong.encode()).unwrap().results == wrong.results);
    wrong.results[0] ^= 1;
    assert!(!wrong.rooted());
    wrong.header.txs = wrong.txs_root();
    let mut one = state.clone();
    assert_eq!(apply(&mut one, &wrong), Err(Reject::Results));
    let mut none = block(&state, vec![]);
    none.results = vec![0];
    none.header.txs = none.txs_root();
    assert_eq!(apply(&mut one, &none), Err(Reject::Results));

    // Where the machine does not start there is no answer, and the block is not to blame.
    let (b, none) = (block(&state, vec![tx]), Machine::apart(Command::new("no such program")));
    assert_eq!(one.apply(&b, &WORK, b.header.time, |_| true, &none).err(), Some(Reject::Machine));
    assert!(one == state, "nothing has changed");
}

#[test]
fn a_block_s_calls_take_so_many_steps_and_no_more() {
    if !(FULL_FROM..).contains(&PAID) {
        return;
    }
    let (mut state, coins) = rich(12);
    let (first, at) = puts((coins, 0), &[], 20_000);
    let tx = call(&state, (coins, 0), first);
    step(&mut state, &tx);
    let asks = |n: u32, most| call(&state, (coins, n), Full { most, ..asking(at, &[], 5_000) });
    // Two keys and its program, which each call reads for itself.
    let least = 2 * full::NAME + parrot().len() as u64 * full::READ;
    let eleven = |tenth| {
        let most = |n| [full::STEPS, tenth, least][usize::from(n > 9) + usize::from(n > 10)];
        (1..12).map(|n| asks(n, most(n))).collect::<Vec<_>>()
    };
    assert_eq!(next(&mut state.clone(), eleven(full::STEPS)), Err(Reject::Steps));
    assert_eq!(next(&mut state.clone(), eleven(full::STEPS - least + 1)), Err(Reject::Steps));
    assert_eq!(next(&mut state.clone(), eleven(full::STEPS - least)), Ok(()));
}

#[test]
fn a_call_that_does_not_pay_for_the_programs_it_names_is_in_no_block() {
    if !(FULL_FROM..).contains(&PAID) {
        return;
    }
    let (mut state, coins) = rich(4);
    let (first, at) = puts((coins, 0), &[], 20_000);
    let tx = call(&state, (coins, 0), first);
    step(&mut state, &tx);
    let other = keys::t_full(&full::program(&clock()), &coins, 1);
    let waits = {
        let names = [(at, [b"key".to_vec()].into()), (other, BTreeSet::new())].into();
        let most = parrot().len() as u64 * full::READ + full::NAME;
        call(&state, (coins, 2), Full { most, names, ..asking(at, &[], 5_000) })
    };
    let less = |tx: &Tx| {
        let full = tx.full.clone().unwrap();
        call(&state, (coins, 2), Full { most: full.most - 1, ..full })
    };
    assert_eq!(refusal(&state, less(&waits)), Some(Reject::Steps), "the one that is called");
    assert_eq!(refusal(&state, copy(&waits)), None, "the other is not there yet");
    let tx = call(&state, (coins, 1), clocks(To::New(clock()), other, 0));
    step(&mut state, &tx);
    assert!(state.contract(&other).is_some());
    assert_eq!(refusal(&state, waits), Some(Reject::Steps), "and now it is, and has to be read");
}
