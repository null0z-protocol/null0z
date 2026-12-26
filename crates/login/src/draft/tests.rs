//! Drafts that are what their request says, and each way one is not.

use super::*;
use tx::{Called, TInput};

const SITE: TAddr = [3; T_ADDR];
const SELLER: TAddr = [4; T_ADDR];
const MAKER: TAddr = [6; T_ADDR];
const STRANGER: TAddr = [7; T_ADDR];
/// Another address of the wallet's.
const MINE: TAddr = [8; T_ADDR];
/// The least a coin that carries something holds here, and what most of them hold.
const LEAST: u64 = 10_000;
const DEPOSIT: u64 = 20_000;

/// A coin spent: the account's, one an address signs for, or a contract's.
#[derive(Clone)]
enum Spent {
    Own(u64, Option<Asset>),
    Signed(TAddr),
    Lay(TAddr, u64, Option<Asset>),
}
use Spent::{Lay, Own, Signed};

/// A coin made.
type To = (TAddr, u64, Option<Asset>);

fn account() -> &'static keys::Spend {
    static KEYS: std::sync::LazyLock<keys::Spend> = std::sync::LazyLock::new(|| keys::transparent(&[7; 32], 0));
    &KEYS
}

fn me() -> TAddr {
    keys::t_address(account())
}

fn key() -> Digest {
    kit::key(&keys::public(account()).0)
}

fn on(kind: Kind) -> Action {
    Action {
        action: kind,
        word: None,
        what: Some("boat".into()),
        object: 412,
        with: 0,
        part: None,
        token: None,
        count: 1,
        offer: 0,
        to: None,
        price: 0,
        nlz: 5,
        fee: 5,
        deposit: 0,
        pays: vec![],
        uses: vec![],
        transaction: None,
    }
}

fn on_shells(kind: Kind, count: u64) -> Action {
    Action { what: None, object: 0, token: Some(shell()), count, ..on(kind) }
}

fn shell() -> Token {
    Token { issuer: MAKER, name: *b"shell\0\0\0\0\0\0\0\0\0\0\0", marks: 0, places: 2 }
}

#[expect(clippy::unnecessary_wraps, reason = "what a coin carries")]
fn shells(amount: u64) -> Option<Asset> {
    Some(Asset::Token(shell(), amount))
}

#[expect(clippy::unnecessary_wraps, reason = "what a coin carries")]
fn boat(number: u64, says: u8) -> Option<Asset> {
    let data = [&[1][..], &number.to_le_bytes(), &[says]].concat();
    Some(Asset::Object { issuer: MAKER, marks: 0, data })
}

fn by(issuer: TAddr, thing: Option<Asset>) -> Option<Asset> {
    thing.map(|thing| match thing {
        Asset::Token(token, amount) => Asset::Token(Token { issuer, ..token }, amount),
        Asset::Object { marks, data, .. } => Asset::Object { issuer, marks, data },
    })
}

/// A transaction of these coins with a fee of 5.
fn drafted(inputs: Vec<TInput>, made: &[To], codes: &[Vec<u8>]) -> Tx {
    let t_outputs = made.iter().map(|&(t_addr, value, _)| TOutput { value, t_addr }).collect();
    let carried = (0..).zip(made).filter_map(|(at, (.., asset))| Some((at, asset.clone()?))).collect();
    Tx {
        version: tx::VERSION,
        anchor: [0; 64],
        not_before: 9,
        reveal: [0; 32],
        pool: 0,
        nullifiers: vec![],
        outputs: vec![],
        moves: vec![],
        t_inputs: inputs,
        t_outputs,
        fee: 5,
        proof: vec![],
        bond: None,
        carried,
        calls: codes.iter().map(|code| Called { code: code.clone(), args: vec![vec![0; 8]] }).collect(),
        full: None,
        seals: vec![],
    }
}

/// An input that a key at `signer` signs, or a contract's with none.
fn input(tx: Digest, signer: Option<TAddr>) -> TInput {
    let (key, other, signature) = ([0; T_KEY].into(), [0; T_ADDR], [0; keys::T_SIGNATURE].into());
    let unsigned = signer.map(|signer| (signer, [0; 64]));
    TInput { tx, index: 0, key, other, signature, locked: None, fallback: None, multi: None, unsigned }
}

/// The draft of these coins, and what each of the account's holds.
fn draft(spent: &[Spent], made: &[To], codes: &[Vec<u8>]) -> (Draft, Vec<(Digest, Held)>) {
    let (mut inputs, mut before, mut own) = (vec![], vec![], vec![]);
    for (at, from) in (1u8..).zip(spent) {
        let id = [at; 64];
        inputs.push(match from {
            Own(value, asset) => {
                own.push((id, (*value, asset.clone())));
                input(id, Some(me()))
            }
            Signed(signer) => input(id, Some(*signer)),
            Lay(t_addr, value, asset) => {
                let made = drafted(vec![input(id, Some(SITE))], &[(*t_addr, *value, asset.clone())], &[]);
                before.push(made);
                input(before[before.len() - 1].id(), None)
            }
        });
    }
    let (key, _) = keys::public(account());
    (Draft { tx: drafted(inputs, made, codes), made: before, key, other: keys::t_other(account()) }, own)
}

fn asked(action: &Action, transaction: Digest) -> Request {
    let asks = Asks::Approve(Box::new(Action { transaction: Some(transaction), ..action.clone() }));
    Request { site: "https://play.example".into(), address: me(), nonce: [9; 32], issued: 1, expires: 121, asks }
}

fn says(action: &Action, spent: &[Spent], made: &[To], codes: &[Vec<u8>]) -> Result<Shown, No> {
    let (draft, own) = draft(spent, made, codes);
    let read = Draft::parse(&draft.text()).expect("a draft reads back");
    let held = |id: &Digest, index| own.iter().find(|(of, _)| of == id && index == 0).map(|(_, held)| held.clone());
    read.does(&asked(action, draft.tx.id()), held, |address| *address == MINE, 9)
}

/// Whether it is what the request says.
fn fits(action: &Action, spent: &[Spent], made: &[To], codes: &[Vec<u8>]) -> bool {
    says(action, spent, made, codes).is_ok()
}

#[test]
fn a_draft_is_the_one_transaction_the_request_names() {
    let action = Action { word: Some("mend".into()), ..on(Kind::Use) };
    let (good, own) = draft(&[Own(10_000, None)], &[(me(), 9_995, None)], &[]);
    let id = good.tx.id();
    let held = |id: &Digest, _| own.iter().find(|(of, _)| of == id).map(|(_, held)| held.clone());
    let does = |draft: &Draft, id, height| draft.does(&asked(&action, id), held, |_| false, height);
    assert_eq!(does(&good, id, 9), Ok(Shown { leaves: 5, ..Shown::default() }));
    assert!(does(&good, [1; 64], 9).is_err(), "another transaction");
    assert!(does(&good, id, 8).is_err(), "one for a later block");
    let sign_in = Request { asks: Asks::SignIn("Sign in".into()), ..asked(&action, id) };
    assert!(good.does(&sign_in, held, |_| false, 9).is_err(), "a sign-in has none");
    assert!(does(&Draft { other: [1; T_ADDR], ..good }, id, 9).is_err(), "another account's key");
    let with = |change: fn(&mut Tx)| {
        let mut draft = draft(&[Own(10_000, None)], &[(me(), 9_995, None)], &[]).0;
        change(&mut draft.tx);
        does(&draft, draft.tx.id(), 9)
    };
    assert!(with(|_| ()).is_ok());
    assert!(with(|tx| tx.nullifiers = vec![[1; 64]]).is_err(), "a note spent");
    assert!(with(|tx| tx.bond = Some(tx::Bond::Leave([1; 64]))).is_err(), "a bond");
    let full = tx::Full {
        to: tx::To::At([9; T_ADDR]),
        words: vec![],
        coins: 0,
        lays: 0,
        gives: vec![],
        back: [9; T_ADDR],
        least: (0, vec![]),
        until: 9,
        most: 0,
        names: tx::full::Names::new(),
    };
    let mut calls = draft(&[Own(10_000, None)], &[(me(), 9_995, None)], &[]).0;
    calls.tx.full = Some(full);
    assert!(does(&calls, calls.tx.id(), 9).is_err(), "a call to a full contract");
    let mut locked = draft(&[Own(10_000, None)], &[(me(), 9_995, None)], &[]).0;
    locked.tx.t_inputs[0].locked = Some(tx::Locked { height: 1, other: SITE, secret: Err([0; 32]) });
    let id = locked.tx.id();
    assert!(does(&locked, id, 9).is_err(), "a coin under a lock");

    for bad in ["", "null0z draft 1\n", "null0z draft 2\n"] {
        assert!(Draft::parse(bad).is_none(), "{bad}");
    }
    let text = draft(&[Own(10_000, None), Lay(SITE, 5_000, None)], &[(me(), 9_995, None)], &[]).0.text();
    assert!(Draft::parse(&text).is_some_and(|draft| draft.made.len() == 1));
    for at in 0..text.len() {
        for with in ["", "\n", "0", "x", "é"] {
            let mut bent = text.clone().into_bytes();
            bent.splice(at..=at, with.bytes());
            let _ = Draft::parse(&String::from_utf8_lossy(&bent));
        }
    }
    assert!(Draft::parse(&format!("{text}made: {}\n", "0".repeat(DRAFTED))).is_none(), "too long");
}

#[test]
fn a_use_costs_what_it_says_and_its_things_come_back() {
    let grow = Action { word: Some("grow".into()), with: 97, pays: vec![(30, shell())], ..on(Kind::Use) };
    let spent = [Own(10_000, None), Own(70_000, boat(412, 1)), Own(DEPOSIT, boat(97, 1)), Own(DEPOSIT, shells(50))];
    let made =
        [(me(), 9_995, None), (me(), 70_000, boat(412, 2)), (me(), DEPOSIT, boat(97, 1)), (me(), DEPOSIT, shells(20))];
    let named = vec![boat(412, 1).unwrap(), boat(97, 1).unwrap()];
    assert_eq!(says(&grow, &spent, &made, &[]), Ok(Shown { leaves: 5, named, ..Shown::default() }));
    let with = |at: usize, to: To| {
        let mut made = made.clone();
        made[at] = to;
        fits(&grow, &spent, &made, &[])
    };
    let and = |to: To| fits(&grow, &spent, &[&made[..], &[to]].concat(), &[]);
    assert!(!with(0, (me(), 9_994, None)), "a coin more leaves");
    assert!(!with(0, (STRANGER, 9_995, None)), "the change to another");
    assert!(!with(1, (me(), 69_999, boat(412, 2))), "a coin off the thing");
    assert!(!with(1, (STRANGER, 70_000, boat(412, 2))), "the thing to another");
    let under = [&[(me(), 9_985, None), (me(), 70_010, boat(412, 2))], &made[2..]].concat();
    assert!(!fits(&grow, &spent, &under, &[]), "more free coins put under it");
    let across =
        [&made[..1], &[(me(), 30_000, boat(412, 2)), (me(), DEPOSIT + 40_000, boat(97, 1))], &made[3..]].concat();
    assert!(!fits(&grow, &spent, &across, &[]), "coins from under the one put under the other");
    let mut other = made.clone();
    let Some(Asset::Object { data, .. }) = &mut other[1].2 else { panic!("a boat") };
    data[0] += 1;
    assert_eq!(says(&grow, &spent, &other, &[]).unwrap().turns, [412], "back as another kind");
    assert!(!with(1, (me(), 70_000, boat(413, 2))), "another number");
    assert!(!with(1, (me(), 70_000, by(SITE, boat(412, 2)))), "another maker's");
    assert!(!with(1, (me(), 70_000, None)), "no thing");
    assert!(!with(2, (me(), DEPOSIT, None)), "the thing beside it gone");
    assert!(!with(3, (me(), DEPOSIT, shells(19))), "a shell more");
    assert!(!with(3, (me(), DEPOSIT, shells(21))), "a shell less");
    assert!(and((SITE, LEAST, shells(30))) && !and((SITE, LEAST, shells(31))), "what is paid, and no more, to another");
    assert!(!and((SITE, LEAST, by(SITE, shells(1)))), "a token it does not name");
    assert!(!and((STRANGER, LEAST, boat(500, 1))), "a thing made for a stranger");
    assert!(!and((STRANGER, LEAST, by(me(), shells(1)))), "a token in the account's name");
    assert!(!and((me(), LEAST, by(me(), boat(1, 1)))), "a thing in the account's name");
    assert!(!and((me(), 1_000, None)), "its change in two coins");
    assert!(!and((MAKER, LEAST, boat(500, 1))), "a maker's own count, where nothing is claimed");
    let brought = says(&grow, &spent, &[&made[..], &[(me(), LEAST, boat(500, 1))]].concat(), &[]);
    assert_eq!(brought.unwrap().arrives, [boat(500, 1).unwrap()], "what else arrives is shown");

    let also = |from: Spent, to: Option<To>| {
        let made: Vec<To> = made.iter().cloned().chain(to).collect();
        fits(&grow, &[&spent[..], &[from]].concat(), &made, &[])
    };
    assert!(also(Signed(SITE), Some((SITE, 4_000, None))), "the site's own coin");
    assert!(!also(Signed(MINE), None), "a coin of another address of the wallet's");
    assert!(!also(Lay(MAKER, 9_000, None), None), "a contract's coin");
    assert!(!also(Own(1, boat(98, 1)), Some((me(), LEAST, boat(98, 1)))), "a thing it does not name");
    assert!(!also(Own(1, boat(412, 9)), Some((me(), LEAST, boat(412, 9)))), "two of one number");
    let (mut unknown, _) = draft(&spent, &made, &[]);
    unknown.tx.t_inputs[0].index = 1;
    let id = unknown.tx.id();
    assert!(unknown.does(&asked(&grow, id), |_, _| None, |_| false, 9).is_err(), "a coin it does not have");

    let free = Action { nlz: 0, fee: 0, ..grow.clone() };
    let whole = [&[(me(), 10_000, None)][..], &made[1..]].concat();
    assert!(fits(&free, &[&spent[..], &[Signed(SITE)]].concat(), &whole, &[]), "the site pays the fee");
    assert!(!fits(&free, &spent, &made, &[]));
    assert!(!fits(&Action { nlz: 6, fee: 6, ..grow.clone() }, &spent, &made, &[]), "another fee");
}

#[test]
fn a_thing_goes_where_it_says_and_comes_as_it_says() {
    let gift = Action { to: Some(SELLER), ..on(Kind::Give) };
    let spent = [Own(10_000, None), Own(70_000, boat(412, 1))];
    let gives = |to: To| says(&gift, &spent, &[(me(), 9_995, None), to], &[]);
    let whole = gives((SELLER, 70_000, boat(412, 1)));
    let named = vec![boat(412, 1).unwrap()];
    assert_eq!(whole, Ok(Shown { leaves: 5, beside: 60_000, named, ..Shown::default() }), "what lies on it is shown");
    assert!(gives((STRANGER, 70_000, boat(412, 1))).is_err(), "to another");
    assert!(gives((SELLER, 70_000, boat(412, 2))).is_err(), "changed on the way");
    assert!(gives((SELLER, 69_999, boat(412, 1))).is_err(), "less on it");
    let other = [Own(10_000, None), Own(70_000, boat(413, 1))];
    let made = [(me(), 9_995, None), (SELLER, 70_000, boat(413, 1))];
    assert!(!fits(&gift, &other, &made, &[]), "another thing");
    let swapped = [(me(), 9_995, None), (SELLER, 70_000, boat(412, 1)), (me(), LEAST, boat(5, 1))];
    assert!(!fits(&gift, &spent, &swapped, &[]), "a thing for it");
    let two = [Own(10_000, None), Own(70_000, boat(412, 1)), Own(5, boat(412, 1))];
    assert!(!fits(&gift, &two, &[(me(), 10_000, None), (SELLER, 70_000, boat(412, 1))], &[]), "two alike, one given");
    // 40,000 that lay under the account's shells, put under the boat.
    let rich = [Own(10_000, None), Own(70_000, boat(412, 1)), Own(50_000, shells(50))];
    let moved = |on: u64, back: u64| [(me(), 9_995, None), (SELLER, on, boat(412, 1)), (me(), back, shells(50))];
    assert!(fits(&gift, &rich, &moved(70_000, 50_000), &[]));
    assert!(!fits(&gift, &rich, &moved(110_000, LEAST), &[]), "coins from under a token that go with the thing");

    for kind in [Kind::Return, Kind::Destroy] {
        let ends = |made: &[To]| fits(&on(kind), &spent, made, &[]);
        assert!(ends(&[(me(), 79_995, None)]), "what lay on it comes back");
        assert!(!ends(&[(me(), 9_995, None)]), "and does not go");
        assert!(!ends(&[(me(), 9_995, None), (me(), 70_000, boat(412, 1))]), "not ended");
        assert!(!ends(&[(me(), 79_995, None), (STRANGER, LEAST, boat(412, 1))]), "given away");
        assert!(!fits(&on(kind), &other, &[(me(), 79_995, None)], &[]), "another");
    }
    let mint = Action { nlz: 5 + DEPOSIT, deposit: DEPOSIT, ..on(Kind::Mint) };
    let own = [Own(10_000 + DEPOSIT, None)];
    let mints = |spent: &[Spent], made: &[To]| says(&mint, spent, &[&[(me(), 9_995, None)], made].concat(), &[]);
    let shown = mints(&own, &[(me(), DEPOSIT, boat(412, 1))]).unwrap();
    assert_eq!((shown.arrives, shown.named), (vec![boat(412, 1).unwrap()], vec![boat(412, 1).unwrap()]));
    assert!(mints(&own, &[(me(), DEPOSIT, boat(413, 1))]).is_err(), "another");
    assert!(mints(&own, &[]).is_err(), "none");
    assert!(mints(&own, &[(me(), DEPOSIT, boat(412, 1)), (me(), LEAST, boat(412, 1))]).is_err(), "two");
    let beside = [&own[..], &[Own(DEPOSIT, shells(50))]].concat();
    let and = |under| mints(&beside, &[(me(), DEPOSIT, boat(412, 1)), (me(), under, shells(50))]);
    assert_eq!(and(DEPOSIT).unwrap().leaves, 5 + DEPOSIT);
    assert!(and(DEPOSIT - 1).is_err(), "a loss under something else that passes for the deposit");
    let had = [&own[..], &[Own(5, boat(412, 1))]].concat();
    assert!(!fits(&mint, &had, &[(me(), 10_000, None), (me(), DEPOSIT, boat(412, 1))], &[]), "one it had");
}

#[test]
fn an_offer_lies_in_a_contract_the_wallet_makes_itself() {
    let mine = me();
    let (key, spent) = (key(), [Own(10_000, None), Own(DEPOSIT, boat(412, 1))]);
    let own = (&mine, &key);
    let sale = Action { price: 50, ..on(Kind::Offer) };
    let into = |action: &Action, code: Vec<u8>| {
        fits(action, &spent, &[(mine, 9_995, None), (keys::t_contract(&code), DEPOSIT, boat(412, 1))], &[])
    };
    assert!(into(&sale, kit::offer(own, 50)));
    assert!(!into(&sale, kit::offer(own, 49)), "at another price");
    assert!(!into(&sale, kit::offer((&STRANGER, &key), 50)), "paid to another");
    assert!(!into(&sale, kit::offer((&mine, &[1; 64]), 50)), "another's to take back");
    assert!(!into(&sale, kit::offer_to(own, &SELLER, 50)), "to one, where it says anyone");
    let to_one = Action { to: Some(SELLER), ..sale.clone() };
    assert!(into(&to_one, kit::offer_to(own, &SELLER, 50)));
    assert!(!into(&to_one, kit::offer(own, 50)), "to anyone, where it says one");

    let shells_for = |action: &Action, code: Vec<u8>, left: u64, put: u64| {
        let spent = [Own(10_000 + DEPOSIT, None), Own(DEPOSIT, shells(50))];
        let made =
            [(mine, 9_995, None), (mine, DEPOSIT, shells(left)), (keys::t_contract(&code), DEPOSIT, shells(put))];
        fits(action, &spent, &made, &[])
    };
    let sale = Action { price: 3, nlz: 5 + DEPOSIT, deposit: DEPOSIT, ..on_shells(Kind::Offer, 20) };
    assert!(shells_for(&sale, kit::offer_in_parts(own, 3, least(20)), 30, 20));
    assert!(!shells_for(&sale, kit::offer_in_parts(own, 60, least(20)), 30, 20), "the sum for each");
    assert!(!shells_for(&sale, kit::offer(own, 60), 30, 20), "sold whole, where any number is offered");
    assert!(!shells_for(&sale, kit::offer_in_parts(own, 3, least(20)), 29, 21), "one more than it says");
    assert!(!shells_for(&sale, kit::offer_in_parts(own, 3, least(20)), 30, 19), "one gone on the way");
    let under = |held: u64, put: u64| {
        let at = keys::t_contract(&kit::offer_in_parts(own, 3, least(20)));
        let made = [(mine, 9_995, None), (mine, DEPOSIT, shells(30)), (at, put, shells(20))];
        fits(&sale, &[Own(10_000 + DEPOSIT, None), Own(held, shells(50))], &made, &[])
    };
    assert!(under(DEPOSIT, DEPOSIT) && !under(DEPOSIT, DEPOSIT - 1), "the deposit does not lie in the offer");
    assert!(!under(DEPOSIT + 7, DEPOSIT + 7), "more than the deposit goes into it");
    let to_one = Action { to: Some(SELLER), ..sale };
    assert!(shells_for(&to_one, kit::offer_to(own, &SELLER, 60), 30, 20), "the sum, for all of it");
    assert!(!shells_for(&to_one, kit::offer_to(own, &SELLER, 3), 30, 20), "all for the price of one");
}

#[test]
fn a_purchase_pays_the_seller_and_all_it_buys_arrives() {
    let (mine, seller) = (me(), (&SELLER, &[9; 64]));
    let buy = Action { price: 5_000, nlz: 5_005, offer: 88, to: Some(SELLER), ..on(Kind::Buy) };
    let own = Own(10_000, None);
    let (change, price) = ((mine, 4_995, None), (SELLER, 5_000, None));
    let bought = (mine, DEPOSIT, boat(412, 1));
    let from = |code: &Vec<u8>, holds: Option<Asset>, made: &[To]| {
        let lay = Lay(keys::t_contract(code), DEPOSIT, holds);
        says(&buy, &[own.clone(), lay], made, std::slice::from_ref(code))
    };
    let code = kit::offer(seller, 5_000);
    let good = [change.clone(), price.clone(), bought.clone()];
    let is = vec![boat(412, 1).unwrap()];
    let shown = Shown { leaves: 5_005, arrives: is.clone(), named: is, ..Shown::default() };
    assert_eq!(from(&code, boat(412, 1), &good), Ok(shown));
    assert!(from(&kit::offer_to(seller, &mine, 5_000), boat(412, 1), &good).is_ok(), "one made to the account");
    assert!(from(&kit::offer_to(seller, &STRANGER, 5_000), boat(412, 1), &good).is_err(), "one made to another");
    assert!(from(&kit::offer(seller, 5_001), boat(412, 1), &good).is_err(), "at another price");
    assert!(from(&kit::offer((&STRANGER, &[9; 64]), 5_000), boat(412, 1), &good).is_err(), "another seller's");
    assert!(from(&code, boat(413, 1), &good).is_err(), "another thing in it");
    let unpaid = [change.clone(), (STRANGER, 5_000, None), bought.clone()];
    assert!(from(&code, boat(412, 1), &unpaid).is_err(), "the price to another");
    let short = [change.clone(), (SELLER, 4_999, None), bought.clone()];
    assert!(from(&code, boat(412, 1), &short).is_err(), "the seller short");
    let kept = [change.clone(), price.clone(), (mine, DEPOSIT - 1, boat(412, 1))];
    assert!(from(&code, boat(412, 1), &kept).is_err(), "a coin off it");
    let changed = [change.clone(), price.clone(), (mine, DEPOSIT, boat(412, 2))];
    assert!(from(&code, boat(412, 1), &changed).is_err(), "changed on the way");
    assert!(from(&code, boat(412, 1), &[change.clone(), price.clone()]).is_err(), "nothing arrives");
    assert!(says(&buy, std::slice::from_ref(&own), &good[..2], &[]).is_err(), "no offer");
    let lay = Lay(keys::t_contract(&code), DEPOSIT, boat(412, 1));
    assert!(says(&buy, &[own.clone(), lay.clone()], &good, &[]).is_err(), "not called");
    let two = [own.clone(), Lay(MAKER, 1_000, None), lay.clone()];
    assert!(says(&buy, &two, &good, std::slice::from_ref(&code)).is_err(), "another contract's coin with it");
    let second = [&good[..], &[(mine, LEAST, boat(500, 1))]].concat();
    assert!(from(&code, boat(412, 1), &second).is_err(), "a second thing made");
    let swept = [own.clone(), lay.clone(), Own(LEAST, boat(98, 1))];
    let made = [(mine, 4_995 + LEAST, None), price.clone(), bought.clone()];
    assert!(
        says(&buy, &swept, &made, std::slice::from_ref(&code)).is_err(),
        "a thing of the account's spent on the way"
    );
    let (mut untold, held) = draft(&[own.clone(), lay], &good, std::slice::from_ref(&code));
    untold.made.clear();
    let id = untold.tx.id();
    let held = |_: &Digest, _| Some(held[0].1.clone());
    assert!(untold.does(&asked(&buy, id), held, |_| false, 9).is_err(), "where the coin lies not shown");
}

#[test]
fn a_part_is_bought_and_the_rest_stays_in_the_offer() {
    let (mine, seller) = (me(), (&SELLER, &[9; 64]));
    let buy = |count, price, deposit| {
        let nlz = price * count + 5 + deposit;
        Action { price, nlz, deposit, offer: 88, to: Some(SELLER), ..on_shells(Kind::Buy, count) }
    };
    let buys = |action: &Action, code: &Vec<u8>, made: &[To]| {
        let spent = [Own(100_000, None), Lay(keys::t_contract(code), DEPOSIT, shells(50))];
        fits(action, &spent, made, std::slice::from_ref(code))
    };
    let code = kit::offer_in_parts(seller, 300, least(1_000));
    let at = keys::t_contract(&code);
    let part = [(mine, 73_995, None), (SELLER, 6_000, None), (at, DEPOSIT, shells(30)), (mine, DEPOSIT, shells(20))];
    let some = buy(20, 300, DEPOSIT);
    assert!(buys(&some, &code, &part));
    let with = |at: usize, to: To| {
        let mut made = part.clone();
        made[at] = to;
        buys(&some, &code, &made)
    };
    assert!(!with(3, (mine, DEPOSIT, shells(19))), "one short");
    assert!(!with(2, (at, DEPOSIT, shells(29))), "one too few left");
    assert!(!with(2, (at, DEPOSIT - 1, shells(30))), "a coin of the offer's gone");
    assert!(!with(2, (STRANGER, DEPOSIT, shells(30))), "the rest to a stranger");
    assert!(!buys(&some, &code, &[&part[..], &[(at, 1_000, None)]].concat()), "a second coin in the offer");
    assert!(!buys(&buy(51, 300, 0), &code, &part), "more than it holds");
    let nine = [(mine, 77_295, None), (SELLER, 2_700, None), (at, DEPOSIT, shells(41)), (mine, DEPOSIT, shells(9))];
    assert!(!buys(&buy(9, 300, DEPOSIT), &code, &nine), "less than its least amount");
    let ten = [(mine, 76_995, None), (SELLER, 3_000, None), (at, DEPOSIT, shells(40)), (mine, DEPOSIT, shells(10))];
    assert!(buys(&buy(10, 300, DEPOSIT), &code, &ten));

    let all = [(mine, 84_995, None), (SELLER, 15_000, None), (mine, DEPOSIT, shells(50))];
    assert!(buys(&buy(50, 300, 0), &code, &all), "all of it, and what lay with it");
    let kept = [(mine, 84_995, None), (SELLER, 15_000, None), (mine, DEPOSIT - 1, shells(50))];
    assert!(!buys(&buy(50, 300, 0), &code, &kept), "a coin off it");
    assert!(!buys(&buy(50, 300, 0), &code, &[&all[..], &[(at, 1_000, None)]].concat()), "a coin left in the offer");
    let to_one = kit::offer_to(seller, &mine, 15_000);
    assert!(buys(&buy(50, 300, 0), &to_one, &all), "an offer to the account, whole");
    let to_one = kit::offer_to(seller, &mine, 6_000);
    let of_it =
        part.clone().map(|(to, value, asset)| (if to == at { keys::t_contract(&to_one) } else { to }, value, asset));
    assert!(!buys(&some, &to_one, &of_it), "which is not sold in parts");
}

#[test]
fn what_is_taken_back_and_what_is_claimed_come_to_the_account() {
    let (mine, key) = (me(), key());
    let own = (&mine, &key);
    let back = Action { offer: 88, count: 0, ..on(Kind::Cancel) };
    let takes = |action: &Action, code: &Vec<u8>, holds: Option<Asset>, made: &[To]| {
        let lay = Lay(keys::t_contract(code), DEPOSIT, holds);
        says(action, &[Own(10_000, None), lay], &[&[(mine, 9_995, None)], made].concat(), std::slice::from_ref(code))
    };
    let home = [(mine, DEPOSIT, boat(412, 1))];
    for code in [kit::offer(own, 7), kit::offer_to(own, &SELLER, 7), kit::offer_in_parts(own, 7, least(500))] {
        let is = vec![boat(412, 1).unwrap()];
        let shown = Shown { leaves: 5, arrives: is.clone(), named: is, ..Shown::default() };
        assert_eq!(takes(&back, &code, boat(412, 1), &home), Ok(shown));
    }
    let code = kit::offer(own, 7);
    assert!(takes(&back, &code, boat(413, 1), &[(mine, DEPOSIT, boat(413, 1))]).is_err(), "another thing");
    assert!(takes(&back, &code, boat(412, 1), &[(STRANGER, DEPOSIT, boat(412, 1))]).is_err(), "to another");
    assert!(takes(&back, &code, boat(412, 1), &[(mine, DEPOSIT - 1, boat(412, 1))]).is_err(), "a coin off it");
    assert!(takes(&back, &code, None, &[(mine, DEPOSIT, None)]).is_err(), "nothing in it");
    let held = kit::held(&mine, &key, 7);
    assert!(takes(&back, &held, boat(412, 1), &home).is_err(), "no offer");
    let anothers = kit::offer((&mine, &[1; 64]), 7);
    assert!(takes(&back, &anothers, boat(412, 1), &home).is_err(), "under another's key");
    let of_shells = Action { offer: 88, ..on_shells(Kind::Cancel, 0) };
    let code = kit::offer_in_parts(own, 7, least(500));
    let shown = takes(&of_shells, &code, shells(30), &[(mine, DEPOSIT, shells(30))]);
    assert_eq!(shown.unwrap().arrives, [shells(30).unwrap()], "what is left of it");
    assert!(takes(&of_shells, &code, shells(30), &[(mine, DEPOSIT, shells(29))]).is_err(), "one short");
    let other = by(SITE, shells(30));
    assert!(takes(&of_shells, &code, other.clone(), &[(mine, DEPOSIT, other)]).is_err(), "another token");

    let claim = Action { nlz: 5 + DEPOSIT, deposit: DEPOSIT, ..on_shells(Kind::Claim, 40) };
    let spent = [Own(10_000 + DEPOSIT, None)];
    let made = [(mine, 9_995, None), (mine, DEPOSIT, shells(40))];
    assert!(fits(&claim, &spent, &made, &[]));
    assert!(!fits(&claim, &spent, &[(mine, 9_995, None), (mine, DEPOSIT, shells(39))], &[]), "one short");
    assert!(!fits(
        &claim,
        &spent,
        &[(mine, 9_995, None), (mine, DEPOSIT / 2, shells(20)), (mine, DEPOSIT / 2, shells(20))],
        &[]
    ));
    // 40,000 that lay under the account's own token, put under the one claimed, whose maker may be able to take the coin.
    let other = by(SITE, shells(50));
    let rich = [&spent[..], &[Own(50_000, other.clone())]].concat();
    let moved = |on, back| [made[0].clone(), (mine, on, shells(40)), (mine, back, other.clone())];
    assert!(fits(&claim, &rich, &moved(DEPOSIT, 50_000), &[]));
    assert!(!fits(&claim, &rich, &moved(DEPOSIT + 40_000, LEAST), &[]), "coins from under one token put under another");
    let swept = [&spent[..], &[Own(LEAST, boat(98, 1))]].concat();
    assert!(!fits(&claim, &swept, &[(mine, 9_995 + LEAST, None), made[1].clone()], &[]), "a thing spent on the way");
    assert!(!fits(&claim, &spent, &[&made[..], &[(mine, LEAST, boat(98, 1))]].concat(), &[]), "a thing made");
    let count = |at: TAddr, to: TAddr| {
        let spent = [&spent[..], &[Lay(at, LEAST, boat(1, 1))]].concat();
        fits(&claim, &spent, &[&made[..], &[(to, LEAST, boat(1, 2))]].concat(), &[])
    };
    assert!(count(MAKER, MAKER), "the count its maker keeps");
    assert!(!count(SITE, MAKER), "another contract's coin");
    assert!(!count(MAKER, STRANGER), "the count to a stranger");
    assert!(
        !fits(&claim, &spent, &[&made[..], &[(MAKER, LEAST, by(SITE, boat(1, 2)))]].concat(), &[]),
        "another's thing"
    );
    assert!(!fits(&claim, &spent, &[&made[..], &[(MAKER, LEAST, shells(1))]].concat(), &[]), "more made than claimed");

    // Out of a coin of the maker's own, which holds the rest again.
    let pool = |holds: Option<Asset>, left: &[To]| {
        fits(&claim, &[&spent[..], &[Lay(MAKER, DEPOSIT, holds)]].concat(), &[&made[..], left].concat(), &[])
    };
    assert!(pool(shells(100), &[(MAKER, DEPOSIT, shells(60))]));
    assert!(pool(shells(40), &[]), "all of it");
    assert!(!pool(shells(39), &[]), "more than it holds");
    assert!(!pool(shells(100), &[(MAKER, DEPOSIT, shells(59))]), "one short");
    assert!(!pool(shells(100), &[(MAKER, DEPOSIT - 1, shells(60))]), "a coin off it");
    assert!(!pool(shells(100), &[(STRANGER, DEPOSIT, shells(60))]), "the rest to a stranger");
    assert!(!pool(shells(100), &[(MAKER, DEPOSIT, shells(60)), (MAKER, LEAST, shells(1))]), "more than the rest");
    assert!(!pool(by(SITE, shells(100)), &[(MAKER, DEPOSIT, by(SITE, shells(60)))]), "another token");
}
