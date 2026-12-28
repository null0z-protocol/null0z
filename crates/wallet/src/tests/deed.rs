//! What a payment did beside paying (`deed`) is told with what the balance really lost or gained by it.

use super::*;
use crate::deed::{Act, Deed};
use crate::ruled::{Calling, Contracted, Goes, call};

/// Another wallet's words.
const THEM: Seed = [6; 32];

/// What `ledger`'s notes under no lock hold.
fn plain(ledger: &Ledger) -> u64 {
    ledger.notes.iter().filter(|(coin, _)| coin.note.lock.is_none()).map(|(coin, _)| coin.note.value).sum()
}

/// A private contract paid into, called for a part of what it holds, called to pay another, and left: each line's
/// amounts are what the balance changed by once a block holds it, and the store keeps them.
#[test]
fn a_private_contracts_lines_have_what_the_balance_changed_by() {
    let (own, other) = (keys::address(&SEED, 0), keys::address(&THEM, 0));
    let rule = ::rule::text::Rule::read("state count\nneed taken + taken2 = 1 and goes_on + goes_on2 = 1").unwrap();
    let mut ledger = Ledger::new(Viewer::new(&SEED, 1)).following(vec![Contracted::new(rule, CONTRACT, 0)], None);
    let mut state = state::State::default();
    let mut mine = |miner: &Address, txs, ledger: &mut Ledger| {
        let next = block(&mut state, miner, txs).encode();
        assert!(ledger.add(Block::decode(&next).unwrap(), NOW, WORK));
    };
    // The wallet's rewards are all there before it pays, so nothing but its payments changes the balance.
    (0..3).for_each(|_| mine(&own, vec![], &mut ledger));
    (0..=money::MATURITY + 2).for_each(|_| mine(&other, vec![], &mut ledger));

    let (fee, until) = (fee(4, 3, 0).unwrap(), ledger.end.height + 3);
    let calls = |ledger: &Ledger, count: u8, leaves, pays: Option<u64>| {
        let known = &ledger.contracts[0];
        let taken = [known.held.first(), None];
        let coins =
            ledger.notes.iter().take(usize::from(taken[0].is_none())).map(|(coin, path)| (coin, *path)).collect();
        let mut state = [0; 16];
        state[0] = count.into();
        let next = [Some(Goes { state, value: leaves, amount: 0 }), None];
        let to = pays.map(|value| (other.clone(), value, 0, [0; MEMO]));
        let calling = Calling { contract: &known.contract, taken, next, until, told: [0; 16], coins, to, fee };
        let (tx, _) = call(&SEED, &calling, ledger.anchor(), ledger.end.height, [count; 32]).unwrap();
        (tx, Deed::called(ledger, &calling))
    };
    let mut did = |ledger: &mut Ledger, (tx, deed): (Tx, Deed), is: (Act, u64, u64)| {
        assert_eq!((deed.act, deed.amount, deed.got, deed.much), (is.0, is.1, is.2, 0));
        let (before, fee) = (plain(ledger), tx.fee);
        let paid = Paid::sent(tx.nullifiers[0], own.owner, (0, fee, ledger.end.height), [0; MEMO]);
        ledger.paid.push(Paid { deed: Some(deed), ..paid });
        mine(&other, vec![Tx { proof: vec![1], ..tx }], ledger);
        assert_eq!(plain(ledger) + deed.amount + fee, before + deed.got);
        assert!(ledger.paid.iter().all(|paid| paid.mined.is_some()));
        assert_eq!(Ledger::decode(ledger.viewer.clone(), &ledger.encode()).unwrap().paid, ledger.paid);
    };
    let sum = money::COIN / 4;
    let paid_in = calls(&ledger, 1, sum, None);
    did(&mut ledger, paid_in, (Act::PaidIn, sum, 0));
    let part = calls(&ledger, 2, sum / 2, None);
    did(&mut ledger, part, (Act::Called, 0, sum / 2));
    let pays = calls(&ledger, 3, sum / 4, Some(sum / 8));
    did(&mut ledger, pays, (Act::Called, 0, sum / 8));
    let (coin, path) = &ledger.backs[0];
    let to = [(keys::address(&SEED, 0), sum / 4 - 1_000, [0; MEMO])];
    let coins = [(coin, *path)];
    let pay = || Payment { coins: &coins, to: &to, fee: 1_000, ..Payment::default() };
    let (back, _) = spend(&SEED, pay(), ledger.anchor(), ledger.end.height, [5; 32]).unwrap();
    let left = (back, Deed::of(&ledger, &pay()).unwrap());
    did(&mut ledger, left, (Act::TakenBack, 0, sum / 4));

    // A store from before has no deeds and ends where they begin; one cut short is no store.
    let mut paid = ledger.paid.clone();
    let kept = crate::deed::kept(&paid);
    for paid in &mut paid {
        paid.deed = None;
    }
    assert!(crate::deed::kept(&paid).is_empty() && crate::deed::read(&mut paid, &[]).is_some());
    assert!(paid.iter().all(|paid| paid.deed.is_none()) && crate::deed::read(&mut paid, &kept[1..]).is_none());
    assert!(crate::deed::read(&mut paid[..1], &kept).is_none(), "of a payment that is not listed");
    assert!(crate::deed::read(&mut paid, &kept).is_some() && paid == ledger.paid);
}

#[test]
fn what_a_payment_did_is_told_by_what_it_spends_and_whom_it_pays() {
    let ledger = Ledger::new(Viewer::new(&SEED, 2));
    let note = |value, much, lock| {
        let thing = if much > 0 { note::Thing { amount: much, asset: [7; 64] } } else { note::Thing::NONE };
        Owned {
            pool: 0,
            position: 0,
            height: 1,
            address: 0,
            owner: [0; 64],
            note: Note { value, thing, rho: [1; 64], memo: [0; MEMO], lock },
            r: Zeroizing::new([0; 64]),
            cm2: [0; 64],
            nullifier: [1; 64],
            returned: false,
        }
    };
    let (coins, five) = (note(1_000, 0, None), note(10, 5, None));
    let sold = note(20, 2, Some(Terms::Sale([9; 64])));
    let of = |notes: &[&Owned], to: Option<(&Seed, u32, u64)>, swap, passing| {
        let coins: Vec<_> = notes.iter().map(|coin| (*coin, [[0; 64]; DEPTH])).collect();
        let to = to.map(|(seed, index, value)| (keys::address(seed, index), value, [0; MEMO]));
        let pay = Payment { coins: &coins, to: to.as_slice(), fee: 1, swap, passing, ..Payment::default() };
        let deed = Deed::of(&ledger, &pay)?;
        assert_eq!(deed.asset, [7; 64]);
        Some((deed.act, deed.much, deed.price, deed.amount, deed.got))
    };
    let two = || Some(Passing::Paid(2));
    assert_eq!(of(&[&coins], Some((&THEM, 0, 50)), None, None), None, "a payment of coins");
    assert_eq!(of(&[&coins], Some((&SEED, 0, 50)), None, None), None, "a move");
    assert_eq!(of(&[&five, &coins], Some((&SEED, 1, 10)), None, two()), None, "to itself");
    assert_eq!(of(&[&five, &coins], Some((&THEM, 0, 10)), None, two()), Some((Act::Given, 2, 0, 10, 0)));
    let sale = Some(Swap::Sale { price: 500 });
    assert_eq!(of(&[&five, &coins], Some((&SEED, 0, 20)), sale, two()), Some((Act::Offered, 2, 500, 20, 0)));
    assert_eq!(of(&[&sold, &coins], Some((&SEED, 0, 20)), None, two()), Some((Act::Back, 2, 0, 0, 20)));
    let buys = |price| of(&[&sold, &coins], None, Some(Swap::Buy { price, place: [[0; 64]; 2] }), None);
    assert_eq!(buys(500), Some((Act::Bought, 2, 500, 480, 0)), "less the coins that came with it");
    assert_eq!(buys(5), Some((Act::Bought, 2, 5, 0, 15)));
}
