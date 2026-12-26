//! The contracts of [`crate::kit`], each asked what it allows and what it refuses.

use super::*;
use crate::kit;
use core::num::{NonZeroU8, NonZeroU64};
use tx::Token;

const TX: Digest = [9; 64];

struct Party {
    keys: keys::Spend,
    key: Digest,
    t_addr: TAddr,
}

fn party(seed: u8) -> Party {
    let keys = keys::transparent(&[seed; 32], 0);
    let key = kit::key(keys.ml_dsa.verification_key.as_ref());
    Party { keys, key, t_addr: [seed; 48] }
}

/// The place, then `who`'s word to `contract` for the transaction.
fn word(who: &Party, contract: &TAddr, place: u64) -> Vec<Vec<u8>> {
    let signature = keys::contract_sign(&who.keys, &kit::word(contract, &TX), [1; 32]);
    vec![place.to_le_bytes().to_vec(), signature.to_vec(), who.keys.ml_dsa.verification_key.as_ref().to_vec()]
}

fn place(n: u64) -> Vec<Vec<u8>> {
    vec![n.to_le_bytes().to_vec()]
}

fn at(t_addr: TAddr, value: u64) -> Coin {
    Coin { t_addr, value, carries: None, from: None }
}

fn asked(code: &[u8], contract: &TAddr, first: u64, args: &[Vec<u8>], spent: &[Coin], made: &[Coin]) -> bool {
    allows(code, &Call { contract, args, tx: &TX, first, height: first, spent, made, block: &|_| None })
}

#[test]
fn an_escrow_pays_the_seller_or_the_buyer_and_nobody_else() {
    let (buyer, seller, arbiter, other) = (party(1), party(2), party(3), party(4));
    let (contract, fee) = ([8; 48], [6; 48]);
    let code = kit::escrow((&buyer.t_addr, &buyer.key), (&seller.t_addr, &seller.key), &arbiter.key, 100);
    let to = |who: &Party, args: &[Vec<u8>], first: u64| {
        asked(&code, &contract, first, args, &[at(contract, 50), at(fee, 9)], &[at(who.t_addr, 50), at(fee, 8)])
    };
    assert!(to(&seller, &word(&buyer, &contract, 0), 7), "the buyer releases");
    assert!(to(&buyer, &word(&seller, &contract, 0), 7), "the seller gives it back");
    assert!(to(&seller, &word(&arbiter, &contract, 0), 7) && to(&buyer, &word(&arbiter, &contract, 0), 7));
    assert!(!to(&buyer, &word(&buyer, &contract, 0), 7), "the buyer takes it back by their own word");
    assert!(!to(&seller, &word(&seller, &contract, 0), 7), "the seller takes it by their own word");
    assert!(!to(&arbiter, &word(&arbiter, &contract, 0), 7), "the arbiter pays itself");
    assert!(!to(&other, &word(&arbiter, &contract, 0), 7), "the arbiter pays a third");
    assert!(!to(&seller, &word(&other, &contract, 0), 7), "a key that is none of the three");
    assert!(!to(&seller, &word(&buyer, &[7; 48], 0), 7), "a word to another contract");
    assert!(to(&buyer, &place(0), 100) && !to(&buyer, &place(0), 99), "back to the buyer from its height");
    assert!(!to(&seller, &place(0), 100), "to the seller with no word");

    let short = [at(seller.t_addr, 49), at(fee, 9)];
    assert!(!asked(&code, &contract, 7, &word(&buyer, &contract, 0), &[at(contract, 50), at(fee, 9)], &short), "less");
    let two = [at(contract, 50), at(contract, 50)];
    let once = [at(seller.t_addr, 50), at(fee, 49)];
    assert!(!asked(&code, &contract, 7, &word(&buyer, &contract, 0), &two, &once), "two escrows for one payment");
    let moved = [at(fee, 8), at(seller.t_addr, 50)];
    assert!(!asked(&code, &contract, 7, &word(&buyer, &contract, 0), &[at(contract, 50), at(fee, 9)], &moved), "place");

    // A coin that carries a thing is held with it, and goes with it.
    let thing = || Some(Asset::Object { issuer: [5; 48], marks: 0, data: b"one".to_vec() });
    let with = |t_addr, carries| Coin { carries, ..at(t_addr, 50) };
    let goes = |made: Coin| {
        let spent = [with(contract, thing()), at(fee, 9)];
        asked(&code, &contract, 7, &word(&buyer, &contract, 0), &spent, &[made, at(fee, 8)])
    };
    assert!(goes(with(seller.t_addr, thing())) && !goes(with(seller.t_addr, None)), "the thing goes with the coin");
    let issued = || Coin { carries: Some(Asset::Object { issuer: contract, marks: 0, data: vec![] }), ..at(fee, 1) };
    let spent = [at(contract, 50), at(fee, 9)];
    let minted = [at(seller.t_addr, 50), issued()];
    assert!(!asked(&code, &contract, 7, &word(&buyer, &contract, 0), &spent, &minted), "its own issue made");
    assert!(!asked(&code, &contract, 100, &place(0), &spent, &[at(buyer.t_addr, 50), issued()]), "nor by anyone late");
    assert!(code.len() < 1_000, "{} bytes", code.len());
}

#[test]
fn a_held_payment_is_handed_over_from_its_height_or_taken_back_by_its_payer() {
    let (payer, receiver, other) = (party(1), party(2), party(4));
    let contract = [8; 48];
    let code = kit::held(&receiver.t_addr, &payer.key, 100);
    let spent = || [at(contract, 50), at([6; 48], 9)];
    let to = |who: &Party, args: &[Vec<u8>], first: u64| {
        asked(&code, &contract, first, args, &spent(), &[at(who.t_addr, 50), at([6; 48], 8)])
    };
    assert!(to(&receiver, &place(0), 100) && to(&receiver, &place(0), 500), "by anyone, to whom it is for");
    assert!(!to(&receiver, &place(0), 99), "before its height");
    assert!(!to(&other, &place(0), 100) && !to(&payer, &place(0), 100), "to another");
    assert!(!asked(&code, &contract, 100, &place(0), &spent(), &[at(receiver.t_addr, 49)]), "less than was held");
    assert!(to(&payer, &word(&payer, &contract, 0), 7) && to(&other, &word(&payer, &contract, 0), 7), "its payer's");
    assert!(!to(&receiver, &word(&receiver, &contract, 0), 7), "the receiver before its height");
    assert!(!to(&other, &word(&other, &contract, 0), 7), "another's word");
    let issued = Coin { carries: Some(Asset::Object { issuer: contract, marks: 0, data: vec![] }), ..at([6; 48], 1) };
    let minted = [at(receiver.t_addr, 50), issued];
    assert!(!asked(&code, &contract, 100, &place(0), &spent(), &minted), "its own issue made by whoever hands it over");
    let issued = Coin { carries: Some(Asset::Object { issuer: contract, marks: 0, data: vec![] }), ..at([6; 48], 1) };
    let back = [at(payer.t_addr, 50), issued];
    assert!(!asked(&code, &contract, 7, &word(&payer, &contract, 0), &spent(), &back), "nor by its payer");
    assert!(code.len() < 500, "{} bytes", code.len());
}

#[test]
fn a_recurring_payment_is_taken_once_a_period_and_ended_by_its_payer() {
    let (payer, receiver, other) = (party(1), party(2), party(4));
    let contract = [8; 48];
    let code = kit::recurring(&payer.key, &receiver.key, 10, 30);
    let due = |height: u64, value: u64| {
        let record = Asset::Object { issuer: contract, marks: 0, data: height.to_le_bytes().to_vec() };
        Coin { carries: Some(record), ..at(contract, value) }
    };
    let takes = |who: &Party, first: u64, left: Coin| {
        let (spent, made) = ([due(100, 50), at([6; 48], 9)], [left, at(receiver.t_addr, 10), at([6; 48], 8)]);
        asked(&code, &contract, first, &word(who, &contract, 0), &spent, &made)
    };
    assert!(takes(&receiver, 100, due(130, 40)) && takes(&receiver, 400, due(130, 40)));
    assert!(!takes(&receiver, 99, due(130, 40)), "before it is due");
    assert!(!takes(&receiver, 100, due(130, 39)), "more than the amount");
    assert!(!takes(&receiver, 100, due(100, 40)) && !takes(&receiver, 100, due(129, 40)), "due again too soon");
    assert!(!takes(&receiver, 100, Coin { t_addr: receiver.t_addr, ..due(130, 40) }), "the rest taken away");
    assert!(!takes(&receiver, 100, at(contract, 40)), "the rest left with no height");
    assert!(!takes(&other, 100, due(130, 40)), "another's word");
    let twice = [due(100, 50), due(100, 50)];
    let args = word(&receiver, &contract, 0);
    assert!(!asked(&code, &contract, 100, &args, &twice, &[due(130, 40), due(130, 40)]), "two at once");

    // The payer opens it, adds to it and ends it.
    let args = word(&payer, &contract, 0);
    assert!(asked(&code, &contract, 7, &args, &[at(payer.t_addr, 60)], &[due(100, 50), at(payer.t_addr, 9)]));
    assert!(asked(&code, &contract, 7, &args, &[due(100, 50)], &[at(payer.t_addr, 49)]));
    assert!(code.len() < 1_000, "{} bytes", code.len());
}

#[test]
fn an_offer_is_bought_one_at_a_time_or_taken_back_by_its_seller() {
    let (seller, other) = (party(3), party(4));
    let (contract, buyer) = ([8; 48], [5; 48]);
    let code = kit::offer((&seller.t_addr, &seller.key), 30);
    let (waits, buyers) = (|| at(contract, 100), || at(buyer, 40));
    let buys = |n: u64, spent: &[Coin], made: &[Coin]| asked(&code, &contract, 7, &place(n), spent, made);
    assert!(buys(0, &[waits(), buyers()], &[at(seller.t_addr, 30), at(buyer, 109)]));
    assert!(buys(1, &[buyers(), waits(), buyers()], &[at(buyer, 1), at(seller.t_addr, 30), at(buyer, 148)]));
    assert!(!buys(0, &[buyers(), waits()], &[at(seller.t_addr, 30), at(buyer, 109)]), "a place not the offer's");
    assert!(!buys(0, &[waits(), buyers()], &[at(seller.t_addr, 29), at(buyer, 110)]), "under the price");
    assert!(!buys(0, &[waits(), buyers()], &[at(buyer, 30), at(seller.t_addr, 109)]), "paid at another place");
    assert!(!buys(0, &[waits(), buyers(), waits()], &[at(seller.t_addr, 30), at(buyer, 209)]), "two for one price");
    assert!(!asked(&code, &contract, 7, &[], &[waits(), buyers()], &[at(seller.t_addr, 30)]), "no place named");
    let minted = Coin { carries: Some(Asset::Object { issuer: contract, marks: 0, data: vec![1] }), ..at(buyer, 1) };
    assert!(!buys(0, &[waits(), buyers()], &[at(seller.t_addr, 30), minted]), "a thing made in the offer's name");
    assert!(!buys(0, &[waits(), buyers()], &[laden(at(seller.t_addr, 30)), at(buyer, 109)]), "a laden price");
    let own = || Coin { carries: Some(Asset::Object { issuer: contract, marks: 0, data: vec![1] }), ..at(buyer, 1) };
    let back = [at(seller.t_addr, 98), own()];
    assert!(!asked(&code, &contract, 7, &word(&seller, &contract, 0), &[waits()], &back), "nor by its seller");

    // Two offers of one seller under two codes: each is paid at its own coin's place, so one payment buys one.
    let (dear, second) = (kit::offer((&seller.t_addr, &seller.key), 31), [9; 48]);
    let both = |dear_at: u64, made: &[Coin]| {
        let spent = [waits(), at(second, 100), buyers()];
        asked(&code, &contract, 7, &place(0), &spent, made) && asked(&dear, &second, 7, &place(dear_at), &spent, made)
    };
    assert!(both(1, &[at(seller.t_addr, 30), at(seller.t_addr, 31), at(buyer, 179)]), "each paid");
    assert!(!both(1, &[at(seller.t_addr, 31), at(buyer, 30), at(buyer, 179)]), "one payment for two offers");
    assert!(!both(0, &[at(seller.t_addr, 31), at(buyer, 30), at(buyer, 179)]), "the second names the first's place");
    assert!(asked(&code, &contract, 7, &word(&seller, &contract, 0), &[waits()], &[at(seller.t_addr, 99)]));
    assert!(!asked(&code, &contract, 7, &word(&seller, &[7; 48], 0), &[waits()], &[at(seller.t_addr, 99)]), "a word");
    assert!(
        !asked(&code, &contract, 7, &word(&other, &contract, 0), &[waits()], &[at(other.t_addr, 99)]),
        "not theirs"
    );
    // The seller's word lets the thing go anywhere: into a trade's lock (`keys::t_locked`), for a private payment.
    let item = Some(Asset::Object { issuer: [2; 48], marks: 0, data: vec![7] });
    let (offered, lock) =
        (Coin { carries: item.clone(), ..waits() }, keys::t_locked(&buyer, &seller.t_addr, 90, &[3; 32]));
    let locked = Coin { carries: item, ..at(lock, 112) };
    assert!(asked(&code, &contract, 7, &word(&seller, &contract, 0), &[offered, at(seller.t_addr, 20)], &[locked]));
    assert!(code.len() < 500, "{} bytes", code.len());
}

fn with(mut coin: Coin, carries: Asset) -> Coin {
    coin.carries = Some(carries);
    coin
}

/// The same coin with a stranger's thing on it: no contract pays anyone with such a coin.
fn laden(coin: Coin) -> Coin {
    with(coin, Asset::Object { issuer: [99; 48], marks: 0, data: vec![1] })
}

#[test]
fn an_offer_in_parts_sells_from_its_least_amount_up_and_keeps_the_rest() {
    let (seller, other) = (party(3), party(4));
    let (contract, buyer) = ([8; 48], [5; 48]);
    let code = kit::offer_in_parts((&seller.t_addr, &seller.key), 3, FIVE);
    let of =
        |name: u8, amount: u64| Asset::Token(Token { issuer: [2; 48], name: [name; 16], marks: 0, places: 0 }, amount);
    let offer = || with(at(contract, 10), of(1, 100));
    let left = |amount: u64| with(at(contract, 10), of(1, amount));
    let goods = |amount: u64| with(at(buyer, 10), of(1, amount));
    let buys = |n: u64, spent: &[Coin], made: &[Coin]| asked(&code, &contract, 7, &place(n), spent, made);
    let takes = |bought: u64, price: u64, rest: Coin| {
        buys(1, &[at(buyer, 500), offer()], &[goods(bought), at(seller.t_addr, price), rest, at(buyer, 9)])
    };
    assert!(takes(40, 120, left(60)) && takes(5, 15, left(95)) && takes(99, 297, left(1)), "from the least amount up");
    assert!(!takes(4, 12, left(96)), "less than that");
    assert!(takes(40, 120, with(at(contract, 11), of(1, 60))), "more coins left than it held");
    assert!(!takes(40, 119, left(60)), "under the price");
    assert!(!takes(41, 120, left(59)), "one more than paid for");
    assert!(!takes(9, 27, left(100)) && !takes(9, 27, left(101)), "none bought, or fewer than none");
    assert!(!takes(40, 120, with(at(contract, 9), of(1, 60))), "the coins of the offer taken");
    assert!(!takes(40, 120, with(at(buyer, 10), of(1, 60))), "the rest taken away");
    assert!(!takes(40, 120, with(at(contract, 10), of(2, 60))), "the rest another token");
    assert!(!takes(40, 120, at(contract, 10)), "the rest gone");
    let spent = [at(buyer, 500), offer()];
    assert!(!buys(1, &spent, &[goods(40), laden(at(seller.t_addr, 120)), left(60)]), "a laden price");
    assert!(!buys(1, &spent, &[goods(40), at(buyer, 120), left(60)]), "paid to another");
    let away = [goods(40), at(seller.t_addr, 120), with(at(buyer, 10), of(1, 60)), at(contract, 1)];
    assert!(!buys(1, &spent, &away), "the rest taken away and a bare coin left there");
    assert!(!buys(1, &spent, &[goods(40), at(seller.t_addr, 120), at(buyer, 9), left(60)]), "the rest further on");
    let after = [offer(), at(buyer, 500)];
    assert!(!buys(0, &after, &[at(seller.t_addr, 120), left(60), goods(40)]), "a coin spent after the offer");
    let made = [goods(140), at(buyer, 1), at(seller.t_addr, 120), left(60)];
    assert!(!buys(2, &[at(buyer, 500), offer(), offer()], &made), "two of its coins, one paid for");

    let crowd = |spent: u64, made: u64| {
        let coins = |n| (0..n).map(|_| at(buyer, 500));
        let from: Vec<Coin> = coins(spent - 1).chain([offer()]).collect();
        let paid = coins(spent - 1).chain([at(seller.t_addr, 120), left(60)]).chain(coins(made - spent - 1));
        buys(spent - 1, &from, &paid.collect::<Vec<_>>())
    };
    assert!(crowd(15, 16) && crowd(1, 16) && !crowd(1, 17) && !crowd(16, 17), "more than 16 coins made");

    // All of it, where nothing is left at the contract's address: at any place, as an offer sold whole.
    let few = |lies: Coin| buys(0, &[lies, at(buyer, 500)], &[at(seller.t_addr, 6), goods(2)]);
    assert!(few(left(2)), "what is left, though it is less than the least amount");
    assert!(buys(0, &after, &[at(seller.t_addr, 300), goods(100)]) && !buys(0, &after, &[at(seller.t_addr, 299)]));
    let dear = kit::offer_in_parts((&seller.t_addr, &seller.key), u64::MAX, NonZeroU64::MIN);
    let sold = |rest: u64| {
        let made = [goods(100 - rest), at(seller.t_addr, u64::MAX), left(rest)];
        asked(&dear, &contract, 7, &place(1), &spent, if rest == 0 { &made[..2] } else { &made })
    };
    assert!(sold(99) && !sold(98) && !sold(0), "a price past the most a number holds");

    // Neither coins alone nor an object are sold by it; its seller takes back whatever lies there.
    let thing = || Asset::Object { issuer: [2; 48], marks: 0, data: vec![0; 40] };
    for lies in [at(contract, 10), with(at(contract, 10), thing())] {
        let made = [at(seller.t_addr, 300), at(buyer, 9)];
        assert!(!buys(0, &[lies, at(buyer, 500)], &made), "no token for sale");
    }
    let back =
        |who: &Party, lies: Coin| asked(&code, &contract, 7, &word(who, &contract, 0), &[lies], &[at(who.t_addr, 9)]);
    assert!(back(&seller, offer()) && !back(&other, offer()), "by its seller's word alone");
    assert!(back(&seller, with(at(contract, 10), thing())) && back(&seller, at(contract, 10)), "whatever it is");
    let own = with(at(buyer, 1), Asset::Token(Token { issuer: contract, name: [1; 16], marks: 0, places: 0 }, 1));
    assert!(!buys(1, &spent, &[goods(40), at(seller.t_addr, 120), left(60), own]), "a token made in the offer's name");
    assert!(code.len() < 1_000, "{} bytes", code.len());
}

#[test]
fn an_offer_to_one_buyer_goes_to_that_buyer_alone() {
    let (seller, other) = (party(3), party(4));
    let (contract, buyer) = ([8; 48], [5; 48]);
    let code = kit::offer_to((&seller.t_addr, &seller.key), &buyer, 30);
    let thing = || Asset::Object { issuer: [2; 48], marks: 0, data: vec![7] };
    let spent = || [at(other.t_addr, 40), with(at(contract, 10), thing())];
    let goes = |price: u64, to: Coin| {
        asked(&code, &contract, 7, &place(1), &spent(), &[at(other.t_addr, 1), at(seller.t_addr, price), to])
    };
    assert!(goes(30, with(at(buyer, 10), thing())), "whoever pays");
    assert!(!goes(29, with(at(buyer, 10), thing())), "under the price");
    let made = [at(other.t_addr, 1), laden(at(seller.t_addr, 30)), with(at(buyer, 10), thing())];
    assert!(!asked(&code, &contract, 7, &place(1), &spent(), &made), "a laden price");
    assert!(!goes(30, with(at(other.t_addr, 10), thing())), "to another");
    assert!(!goes(30, with(at(buyer, 9), thing())) && !goes(30, at(buyer, 10)), "not with all it held");
    let good = || [at(other.t_addr, 1), at(seller.t_addr, 30), with(at(buyer, 10), thing())];
    let two = [with(at(contract, 10), thing()), with(at(contract, 10), thing())];
    assert!(!asked(&code, &contract, 7, &place(1), &two, &good()), "two for one price");
    let [change, price, goods] = good();
    let own = with(change, Asset::Object { issuer: contract, marks: 0, data: vec![1] });
    assert!(!asked(&code, &contract, 7, &place(1), &spent(), &[own, price, goods]), "a thing made in the offer's name");
    let first = [with(at(contract, 10), thing()), at(other.t_addr, 40)];
    let made = [at(seller.t_addr, 30), with(at(buyer, 10), thing())];
    assert!(!asked(&code, &contract, 7, &place(0), &first, &made), "a coin spent after the offer");
    assert!(asked(&code, &contract, 7, &word(&seller, &contract, 1), &spent(), &[at(seller.t_addr, 9)]), "taken back");
    assert!(!asked(&code, &contract, 7, &word(&other, &contract, 1), &spent(), &[at(other.t_addr, 9)]));
    assert!(code.len() < 600, "{} bytes", code.len());
}

const FIVE: NonZeroU64 = NonZeroU64::new(5).unwrap();
const NAME: [u8; 16] = *b"points\0\0\0\0\0\0\0\0\0\0";

fn paid(contract: TAddr, amount: u64) -> Coin {
    let token = tx::Token { issuer: contract, name: NAME, marks: 0, places: 0 };
    Coin { carries: Some(Asset::Token(token, amount)), ..at([5; 48], 1_000) }
}

fn counted(contract: TAddr, issuer: TAddr, so_far: u64) -> Coin {
    let count = Asset::Object { issuer, marks: 0, data: so_far.to_le_bytes().to_vec() };
    Coin { carries: Some(count), ..at(contract, 1_000) }
}

#[test]
fn a_payout_goes_to_whom_its_key_signed_and_no_more_than_the_cap_in_all() {
    let (payer, other) = (party(7), party(4));
    let (contract, fee) = ([8; 48], [5; 48]);
    let code = kit::payout(&payer.key, &NAME, (0, 0), 500);
    let by = |who: &Party, made: &[Coin]| asked(&code, &contract, 7, &word(who, &contract, 0), &[at(fee, 9)], made);
    let paid = |amount| paid(contract, amount);
    assert!(by(&payer, &[paid(500), at(fee, 1)]) && by(&payer, &[paid(1)]));
    assert!(by(&payer, &[paid(100), paid(150), at(fee, 1), paid(250)]), "a batch");
    assert!(!by(&payer, &[paid(501), at(fee, 1)]), "over the cap");
    assert!(!by(&payer, &[paid(100), paid(150), at(fee, 1), paid(251)]), "a batch over the cap");
    assert!(!by(&payer, &[paid(u64::MAX), paid(1)]), "a sum past what a number holds");
    assert!(!by(&payer, &[paid(100), counted(fee, contract, 1)]), "an object made with it");
    let named = tx::Token { issuer: contract, name: [7; 16], marks: 0, places: 0 };
    assert!(!by(&payer, &[paid(100), Coin { carries: Some(Asset::Token(named, 5)), ..at(fee, 1) }]), "another name");
    let placed = tx::Token { name: NAME, places: 2, ..named };
    assert!(!by(&payer, &[paid(100), Coin { carries: Some(Asset::Token(placed, 5)), ..at(fee, 1) }]), "other places");
    assert!(!by(&other, &[paid(500)]), "another key");
    assert!(!asked(&code, &contract, 7, &word(&payer, &[7; 48], 0), &[at(fee, 9)], &[paid(500)]), "another contract");
    assert!(code.len() < 400, "{} bytes", code.len());
}

#[test]
fn a_token_is_issued_up_to_its_most_and_its_count_is_born_once() {
    let (issuer, other) = (party(7), party(4));
    let (contract, fee, born_of) = ([8; 48], [5; 48], ([6; 64], 2u32));
    let code = kit::token(&issuer.key, &NAME, (0, 0), 1_000, (&born_of.0, born_of.1));
    let count = |issued| counted(contract, contract, issued);
    let paid = |amount| paid(contract, amount);
    let first = |from| Coin { from: Some(from), ..at(fee, 9) };
    let born = |spent: Coin, made: &[Coin]| asked(&code, &contract, 7, &place(0), &[spent], made);
    assert!(born(first(born_of), &[count(0), at(fee, 1)]));
    assert!(!born(first(([6; 64], 3)), &[count(0), at(fee, 1)]), "another coin");
    assert!(!born(first(born_of), &[count(7), at(fee, 1)]), "a count that begins above 0");
    assert!(!born(first(born_of), &[count(0), count(0)]), "two counts");
    assert!(!born(first(born_of), &[count(0), paid(9)]), "tokens at its birth");
    assert!(!born(first(born_of), &[counted(fee, contract, 0)]), "a count not at the contract");

    let by = |who: &Party, spent: Coin, made: &[Coin]| {
        asked(&code, &contract, 7, &word(who, &contract, 0), &[spent, at(fee, 9)], made)
    };
    let adds = |before, made: &[Coin]| by(&issuer, count(before), made);
    assert!(adds(0, &[count(400), paid(400), at(fee, 1)]) && adds(400, &[count(1_000), paid(600)]));
    assert!(adds(400, &[count(1_000), paid(100), at(fee, 1), paid(200), paid(300)]), "a batch");
    assert!(!adds(400, &[count(1_001), paid(601)]), "past the most");
    assert!(!adds(400, &[count(1_001), paid(300), paid(301)]), "a batch past the most");
    assert!(!adds(400, &[count(400), paid(600)]), "a count left as it was");
    assert!(!adds(400, &[count(900), paid(500), paid(100)]), "a coin of the batch not counted");
    assert!(!adds(400, &[count(500), paid(100), count(0)]), "a second count");
    assert!(!adds(400, &[counted(fee, contract, 500), paid(100)]), "the count taken away");
    let made = || [count(400), paid(400), at(fee, 1)];
    assert!(!by(&issuer, counted(contract, [4; 48], 0), &made()), "a count of another's making");
    assert!(!by(&issuer, counted(fee, contract, 0), &made()), "a count not at the contract");
    assert!(!by(&other, count(0), &made()), "another key");
    assert!(code.len() < 1_000, "{} bytes", code.len());
}

/// A coin of `owner`'s that carries an object of `issuer`'s saying `number`.
fn saying(owner: TAddr, issuer: TAddr, number: u64) -> Coin {
    Coin { carries: Some(Asset::Object { issuer, marks: 0, data: number.to_le_bytes().to_vec() }), ..at(owner, 1) }
}

#[test]
fn a_receipt_says_what_was_paid_and_a_pass_is_good_for_its_term() {
    let (seller, other) = (party(3), party(4));
    let (contract, buyer) = ([8; 48], [5; 48]);
    let (receipt, pass) = (kit::receipt(&seller.key), kit::pass(&seller.key, 30, 1_000));
    let buys = |code: &[u8], first: u64, n: u64, made: &[Coin]| {
        asked(code, &contract, first, &place(n), &[at(buyer, 90)], made)
    };
    let got = |number| saying(buyer, contract, number);
    assert!(buys(&receipt, 7, 0, &[at(contract, 40), got(40), at(buyer, 49)]));
    assert!(buys(&receipt, 7, 1, &[at(buyer, 49), at(contract, 40), got(40)]));
    assert!(!buys(&receipt, 7, 0, &[at(contract, 40), got(41), at(buyer, 49)]), "more than was paid");
    assert!(!buys(&receipt, 7, 0, &[at(seller.t_addr, 40), got(40)]), "paid elsewhere");
    assert!(!buys(&receipt, 7, 0, &[at(contract, 40), got(40), got(40)]), "two receipts for one payment");
    assert!(!buys(&receipt, 7, 0, &[at(contract, 40), at(buyer, 1)]), "no receipt");
    assert!(!buys(&receipt, 7, 0, &[at(contract, 40), saying(buyer, [4; 48], 40)]), "a receipt of another's issue");
    assert!(!buys(&receipt, 7, 0, &[at(contract, 40)]), "nothing after the payment");
    assert!(!buys(&receipt, 7, 0, &[laden(at(contract, 40)), got(40)]), "a laden payment");

    assert!(buys(&pass, 7, 0, &[at(contract, 30), got(1_007)]) && buys(&pass, 500, 0, &[at(contract, 35), got(1_500)]));
    assert!(!buys(&pass, 7, 0, &[at(contract, 29), got(1_007)]), "under the price");
    assert!(!buys(&pass, 7, 0, &[at(contract, 30), got(1_008)]), "good for longer than its term");
    assert!(!buys(&pass, 7, 0, &[at(contract, 30), got(1_007), got(1_007)]), "two passes for one price");

    // What was paid lies at the contract's address: a buyer takes none of it, and the seller takes it all.
    let paid = || [at(contract, 30), at(contract, 40), at(buyer, 90)];
    for code in [&receipt, &pass] {
        assert!(!asked(code, &contract, 7, &place(0), &paid(), &[at(contract, 30), got(1_007)]), "paid from its own");
        let takes = |who: &Party, made: &[Coin]| asked(code, &contract, 7, &word(who, &contract, 0), &paid(), made);
        assert!(takes(&seller, &[at(seller.t_addr, 159)]) && !takes(&other, &[at(other.t_addr, 159)]));
        assert!(!takes(&seller, &[at(seller.t_addr, 158), got(9_999)]), "a pass made as the payments are taken");
        assert!(code.len() < 500, "{} bytes", code.len());
    }
}

#[test]
fn a_draw_is_made_for_a_block_not_yet_mined_and_settled_by_anyone() {
    let (maker, other) = (party(7), party(4));
    let (contract, holder, fee) = ([8; 48], [5; 48], [6; 48]);
    let code = kit::draw(&maker.key, NonZeroU8::new(3).unwrap(), 20);
    let numbers = [111u64, 222, 333];
    let waiting = |height: u64, numbers: &[u64]| {
        let data =
            [&height.to_le_bytes()[..], &holder, &numbers.iter().flat_map(|n| n.to_le_bytes()).collect::<Vec<_>>()];
        Asset::Object { issuer: contract, marks: 0, data: data.concat() }
    };
    let waits = |height| Coin { carries: Some(waiting(height, &numbers)), ..at(contract, 50) };
    // The chain as the state shows it: the block at 120 has an ID once it is buried.
    let asked_at = |height: u64, args: &[Vec<u8>], spent: &[Coin], made: &[Coin]| {
        let block = |named: u64| (named == 120 && height >= 120 + BURIED).then_some([6; 64]);
        allows(&code, &Call { contract: &contract, args, tx: &TX, first: 7, height, spent, made, block: &block })
    };

    let opens = |who: &Party, height: u64, made: Coin| {
        asked_at(height, &word(who, &contract, 0), &[at(fee, 60)], &[made, at(fee, 9)])
    };
    assert!(opens(&maker, 100, waits(100)) && opens(&maker, 90, waits(100)), "for its block's height or a later");
    assert!(!opens(&maker, 101, waits(100)), "for a height already past, whose block may be known");
    assert!(!opens(&other, 100, waits(100)), "another key");
    assert!(!opens(&maker, 100, Coin { t_addr: holder, ..waits(100) }), "not at the contract");
    let short = Coin { carries: Some(waiting(100, &numbers[..2])), ..at(contract, 50) };
    assert!(!opens(&maker, 100, short), "fewer numbers than the draw has");
    let two = [waits(100), waits(100)];
    assert!(!asked_at(100, &word(&maker, &contract, 0), &[at(fee, 60)], &two), "two at once");
    let takes = [at(holder, 50), waits(100)];
    assert!(!asked_at(100, &word(&maker, &contract, 1), &[waits(90), at(fee, 60)], &takes), "a waiting draw taken");

    let lot = hash(Tag::Contract, &[&[&[6; 64][..], &waiting(100, &numbers).encode()].concat()]);
    let drawn = numbers[usize::try_from(u64::from_le_bytes(*lot.first_chunk().unwrap()) % 3).unwrap()];
    let won = |number: u64, value: u64| Coin { value, ..saying(holder, contract, number) };
    let settles =
        |height: u64, n: u64, made: Coin| asked_at(height, &place(n), &[waits(100), at(fee, 9)], &[made, at(fee, 8)]);
    assert!(settles(126, 0, won(drawn, 50)), "by a caller who holds nothing of it");
    assert!(settles(9_000_000, 0, won(drawn, 50)), "years on");
    assert!(numbers.iter().all(|&number| number == drawn || !settles(126, 0, won(number, 50))), "a number not drawn");
    assert!(!settles(125, 0, won(drawn, 50)), "its block not yet buried");
    assert!(!settles(126, 0, won(drawn, 49)), "less than the draw's coin held");
    assert!(!settles(126, 0, Coin { t_addr: fee, ..won(drawn, 50) }), "settled to the caller");
    assert!(!settles(126, 1, won(drawn, 50)), "a place not the coin's");
    assert!(!settles(126, 0, waits(100)), "left as it was");
    let elsewhere = [Coin { t_addr: holder, ..waits(100) }, at(fee, 9)];
    assert!(!asked_at(126, &place(0), &elsewhere, &[won(drawn, 50), at(fee, 8)]), "a draw not at the contract");
    assert!(code.len() < 1_000, "{} bytes", code.len());
}

#[test]
fn a_recipe_turns_one_token_into_another_at_its_rate_and_makes_nothing_else() {
    let (maker, other) = (party(7), party(4));
    let (contract, holder) = ([8; 48], [5; 48]);
    let named = |name: u8| [&[name; 16][..], &[0, 0]].concat().try_into().unwrap();
    let (ore, bar): ([u8; 18], [u8; 18]) = (named(1), named(2));
    let code = kit::recipe(&maker.key, &ore, &bar, NonZeroU64::new(3).unwrap(), 1);
    let of = |name: u8, amount: u64| {
        let token = tx::Token { issuer: contract, name: [name; 16], marks: 0, places: 0 };
        Coin { carries: Some(Asset::Token(token, amount)), ..at(holder, 1) }
    };
    let turns = |spent: &[Coin], made: &[Coin]| asked(&code, &contract, 7, &place(0), spent, made);
    assert!(
        turns(&[of(1, 3)], &[of(2, 1)]) && turns(&[of(1, 10)], &[of(2, 2), of(1, 4)]),
        "once, and twice with change"
    );
    assert!(turns(&[of(1, 5), of(1, 4), of(2, 7)], &[of(2, 9), of(1, 3)]), "from several coins, beside what is held");
    assert!(!turns(&[of(1, 3)], &[of(2, 2)]) && !turns(&[of(1, 2)], &[of(2, 1)]), "more than the rate gives");
    assert!(!turns(&[of(1, 4)], &[of(2, 1)]), "one used up for nothing");
    assert!(
        !turns(&[of(1, 3)], &[of(1, 3)]) && !turns(&[at(holder, 9)], &[of(2, 1)]),
        "nothing turned, and from nothing"
    );
    assert!(!turns(&[of(1, 3)], &[of(2, 1), of(1, 1)]), "the token used up made again");
    assert!(!turns(&[of(2, 1)], &[of(1, 3)]), "turned back");
    assert!(!turns(&[of(1, 3)], &[of(2, 1), of(3, 5)]), "a third token made with it");
    assert!(!turns(&[of(1, 3)], &[of(2, 1), saying(holder, contract, 1)]), "an object made with it");
    let kept = |amount: u64| Coin { t_addr: contract, ..of(1, amount) };
    assert!(!turns(&[kept(30)], &[of(2, 10)]), "the maker's reserve at the contract's address turned");
    assert!(!turns(&[at(contract, 50), of(1, 3)], &[of(2, 1), at(holder, 50)]), "a coin at its address taken");
    assert!(
        asked(&code, &contract, 7, &word(&maker, &contract, 0), &[at(holder, 9)], &[of(1, 500)]),
        "its maker issues"
    );
    assert!(!asked(&code, &contract, 7, &word(&other, &contract, 0), &[at(holder, 9)], &[of(1, 500)]), "another key");
    assert!(code.len() < 500, "{} bytes", code.len());
}

#[test]
fn a_thing_lent_lies_until_its_height_and_goes_back_to_its_owner() {
    let (contract, owner, borrower, fee) = ([8; 48], [1; 48], [2; 48], [6; 48]);
    let code = kit::lent(&owner, &borrower, 100);
    let thing =
        |t_addr| Coin { carries: Some(Asset::Object { issuer: [5; 48], marks: 0, data: vec![9] }), ..at(t_addr, 50) };
    let back = |first: u64, made: Coin| {
        asked(&code, &contract, first, &place(0), &[thing(contract), at(fee, 9)], &[made, at(fee, 8)])
    };
    assert!(back(100, thing(owner)) && back(5_000, thing(owner)), "by anyone, from its height");
    assert!(!back(99, thing(owner)), "before its height");
    assert!(!back(100, thing(borrower)) && !back(100, thing(fee)), "to the borrower, or to the caller");
    assert!(!back(100, at(owner, 50)), "the coin without the thing");
    assert_ne!(code, kit::lent(&owner, &[3; 48], 100), "another borrower is another address");
    assert!(code.len() < 400, "{} bytes", code.len());
}

#[test]
fn an_auction_gives_the_thing_to_the_last_bidder_and_each_one_outbid_their_coins_again() {
    let (contract, seller, first, second, fee) = ([8; 48], [1; 48], [2; 48], [3; 48], [6; 48]);
    let thing = Asset::Object { issuer: [5; 48], marks: 0, data: b"one".to_vec() };
    let born_of = ([6; 64], 2u32);
    let code = kit::auction(&seller, &thing, (&born_of.0, born_of.1), 100, NonZeroU64::new(5).unwrap());
    let bid = |bidder: TAddr, value: u64| {
        let record = Asset::Object { issuer: contract, marks: 0, data: bidder.to_vec() };
        Coin { carries: Some(record), ..at(contract, value) }
    };
    let item = |t_addr: TAddr| Coin { carries: Some(thing.clone()), ..at(t_addr, 20) };
    let asked_at = |height: u64, spent: &[Coin], made: &[Coin]| {
        let (args, block) = (place(0), |_| None);
        let call =
            Call { contract: &contract, args: &args, tx: &TX, first: height, height, spent, made, block: &block };
        allows(&code, &call)
    };

    let opened = |from, made: &[Coin]| asked_at(7, &[Coin { from: Some(from), ..at(seller, 60) }], made);
    assert!(opened(born_of, &[bid(seller, 30), item(contract), at(seller, 9)]), "with a first bid and the thing");
    assert!(!opened(([6; 64], 3), &[bid(seller, 30), item(contract)]), "by another coin");
    assert!(!opened(born_of, &[bid(seller, 30), at(contract, 20)]), "without the thing");
    assert!(!opened(born_of, &[bid(seller, 30), item(seller)]), "the thing kept back");
    assert!(!opened(born_of, &[bid(seller, 30), item(contract), bid(seller, 30)]), "two standing bids");
    assert!(!opened(born_of, &[Coin { t_addr: seller, ..bid(seller, 30) }, item(contract)]), "its bid kept elsewhere");

    let outbid = |height: u64, made: &[Coin]| asked_at(height, &[bid(first, 30), at(second, 90)], made);
    assert!(outbid(99, &[at(first, 30), bid(second, 35), at(second, 54)]), "a step more, the one outbid paid back");
    assert!(!outbid(99, &[at(first, 30), bid(second, 34), at(second, 55)]), "less than a step more");
    assert!(!outbid(99, &[at(first, 29), bid(second, 35), at(second, 55)]), "the one outbid short");
    assert!(!outbid(99, &[laden(at(first, 30)), bid(second, 35), at(second, 54)]), "the one outbid paid a laden coin");
    assert!(!outbid(99, &[at(second, 30), bid(second, 35), at(second, 54)]), "the old bid paid to the new bidder");
    assert!(!outbid(100, &[at(first, 30), bid(second, 35), at(second, 54)]), "at its end");
    assert!(!outbid(99, &[at(first, 30), at(contract, 35), at(second, 54)]), "no standing bid made");
    assert!(!outbid(99, &[at(first, 30), bid(second, 35), bid(second, 1)]), "a second standing bid");
    assert!(!outbid(99, &[at(first, 30), Coin { t_addr: second, ..bid(second, 35) }]), "the standing bid taken away");
    assert!(!asked_at(99, &[item(contract), at(second, 90)], &[item(second), bid(second, 35)]), "the thing as a bid");

    let closed = |height: u64, made: &[Coin]| asked_at(height, &[item(contract), bid(second, 35), at(fee, 9)], made);
    assert!(closed(100, &[item(second), at(seller, 35), at(fee, 8)]), "by anyone, from its end");
    assert!(!closed(99, &[item(second), at(seller, 35), at(fee, 8)]), "before its end");
    assert!(!closed(100, &[item(first), at(seller, 35), at(fee, 8)]), "the thing to one outbid");
    assert!(!closed(100, &[item(second), at(fee, 35), at(fee, 8)]), "the bid to another than the seller");
    assert!(!closed(100, &[item(second), at(seller, 34), at(fee, 9)]), "the seller short");
    assert!(!closed(100, &[at(second, 20), at(seller, 35), at(fee, 8)]), "the coin without the thing");
    assert!(!closed(100, &[item(second), laden(at(seller, 35)), at(fee, 8)]), "the seller paid a laden coin");
    let again = Coin { t_addr: fee, ..bid(second, 8) };
    assert!(!closed(100, &[item(second), at(seller, 35), again]), "a standing bid made again");
    let junk = [at(contract, 20), bid(second, 35), at(fee, 9)];
    assert!(!asked_at(100, &junk, &[at(second, 20), at(seller, 35), at(fee, 8)]), "another coin in the thing's place");
    let three = [item(contract), bid(second, 35), at(contract, 50)];
    assert!(!asked_at(100, &three, &[item(second), at(seller, 35), at(fee, 49)]), "a third coin of the contract's");
    assert!(!asked_at(100, &[bid(second, 35), at(fee, 9)], &[at(seller, 35), at(fee, 8)]), "the bid without the thing");
}

/// An auction by sealed bids at the address of eights, of the ones, with the coin that starts it and its terms.
fn auctioned() -> (Vec<u8>, Asset, (Digest, u32), kit::Sealed) {
    let (thing, born_of) = (Asset::Object { issuer: [5; 48], marks: 0, data: b"one".to_vec() }, ([6; 64], 2));
    let terms = kit::Sealed { close: 100, reveal: 100, settle: 25, deposit: 50, tick: 10, kept: 10 };
    (kit::sealed(&[1; 48], &thing, (&born_of.0, born_of.1), terms).unwrap(), thing, born_of, terms)
}

/// What that auction answers.
fn auction_says(height: u64, args: &[Vec<u8>], spent: &[Coin], made: &[Coin]) -> crate::Answer {
    let (code, block) = (auctioned().0, |_| None);
    answer(&code, &Call { contract: &[8; 48], args, tx: &TX, first: height, height, spent, made, block: &block })
}

fn asked_at(height: u64, args: &[Vec<u8>], spent: &[Coin], made: &[Coin]) -> bool {
    auction_says(height, args, spent, made) <= crate::Answer::Here
}

/// A coin at that auction with an object of its own.
fn ours(data: Vec<u8>, value: u64) -> Coin {
    Coin { carries: Some(Asset::Object { issuer: [8; 48], marks: 0, data }), ..at([8; 48], value) }
}

fn opened(amount: u64, who: TAddr, value: u64) -> Coin {
    ours([&amount.to_le_bytes()[..], &who].concat(), value)
}

fn stands(amount: u64, who: TAddr, value: u64) -> Coin {
    ours([&amount.to_le_bytes()[..], &who, &[0]].concat(), value)
}

fn bid(amount: u64, secret: &[u8], who: TAddr) -> Coin {
    let sealed = hash(Tag::Contract, &[&[&[8; 48][..], &amount.to_le_bytes(), secret, &who].concat()]);
    ours([&sealed[..], &who].concat(), 50)
}

/// The same coin at another address.
fn elsewhere(coin: Coin) -> Coin {
    Coin { t_addr: [6; 48], ..coin }
}

#[test]
fn a_sealed_auction_hides_each_bid_until_the_close_and_takes_from_one_never_opened() {
    let (contract, seller, first, second, fee) = ([8; 48], [1; 48], [2; 48], [3; 48], [6; 48]);
    let (_, thing, born_of, _) = auctioned();
    let item = |t_addr: TAddr, value| Coin { carries: Some(thing.clone()), ..at(t_addr, value) };

    let started_at =
        |height, from, made: &[Coin]| asked_at(height, &place(0), &[Coin { from: Some(from), ..at(seller, 60) }], made);
    let started = |from, made: &[Coin]| started_at(99, from, made);
    assert!(started(born_of, &[stands(30, seller, 30), item(contract, 20), at(seller, 9)]), "the least, and the thing");
    assert!(!started_at(100, born_of, &[stands(30, seller, 30), item(contract, 20)]), "once bids are closed");
    assert!(!started(([6; 64], 3), &[stands(30, seller, 30), item(contract, 20)]), "by another coin");
    assert!(!started(born_of, &[stands(30, first, 30), item(contract, 20)]), "the least another's");
    assert!(!started(born_of, &[stands(30, seller, 29), item(contract, 20)]), "the least not held");
    assert!(!started(born_of, &[stands(30, seller, 30), at(contract, 20)]), "without the thing");
    assert!(!started(born_of, &[stands(30, seller, 30), item(contract, 20), stands(1, seller, 1)]), "two standing");
    assert!(!started(born_of, &[elsewhere(stands(30, seller, 30)), item(contract, 20)]), "the least taken away");
    assert!(!started(born_of, &[stands(30, seller, 30), item(seller, 20)]), "the thing kept");

    let bids = |height: u64, made: &[Coin]| asked_at(height, &place(0), &[at(first, 60)], made);
    assert!(bids(99, &[bid(40, b"one", first), at(first, 9)]), "below the close");
    assert!(!bids(100, &[bid(40, b"one", first), at(first, 9)]), "at the close");
    let after = [at(first, 9), bid(40, b"one", first)];
    assert!(asked_at(99, &place(1), &[at(first, 60)], &after), "at a place where no coin is spent");
    // One transaction calls a contract once, at one place: neither the start's nor the bid's makes both good.
    let both = [stands(30, seller, 30), item(contract, 20), bid(40, b"one", first)];
    assert!(!started(born_of, &both), "a start with a bid");
    let spent = [Coin { from: Some(born_of), ..at(seller, 100) }];
    assert!(!asked_at(99, &place(2), &spent, &both), "a bid with a start");
    assert!(!bids(99, &[Coin { value: 49, ..bid(40, b"one", first) }, at(first, 10)]), "a deposit not the same");
    assert!(!bids(99, &[Coin { t_addr: first, ..bid(40, b"one", first) }, at(first, 9)]), "not at the contract");
    assert!(!bids(99, &[opened(60, first, 50), at(first, 9)]), "a bid made opened");
    assert!(!bids(99, &[stands(60, first, 50), at(first, 9)]), "a bid made standing");
    assert!(!bids(99, &[bid(40, b"one", first), bid(1, b"two", first)]), "two at once");

    // An opening: the bid alone, and nothing of the standing bid or of any other.
    let shown =
        |amount: u64, secret: &[u8]| vec![0u64.to_le_bytes().to_vec(), amount.to_le_bytes().to_vec(), secret.to_vec()];
    let opens = |height: u64, args: Vec<Vec<u8>>, made: Coin| {
        asked_at(height, &args, &[bid(40, b"one", first), at(fee, 9)], &[made, at(fee, 8)])
    };
    assert!(opens(106, shown(40, b"one"), opened(40, first, 50)), "once the close is buried, by anyone");
    assert!(opens(205, shown(40, b"one"), opened(40, first, 50)), "until the openings end");
    assert!(!opens(105, shown(40, b"one"), opened(40, first, 50)), "before");
    assert!(!opens(206, shown(40, b"one"), opened(40, first, 50)), "after the openings");
    assert!(!opens(110, shown(40, b"two"), opened(40, first, 50)), "another secret");
    assert!(!opens(110, shown(50, b"one"), opened(50, first, 50)), "another amount");
    assert!(!opens(110, shown(40, b"one"), opened(41, first, 50)), "made as another amount");
    assert!(!opens(110, shown(40, b"one"), opened(40, second, 50)), "made as another's");
    assert!(!opens(110, shown(40, b"one"), opened(40, first, 49)), "made with less");
    assert!(!opens(110, shown(40, b"one"), stands(40, first, 50)), "made standing");
    assert!(!opens(110, shown(40, b"one"), Coin { t_addr: first, ..opened(40, first, 50) }), "taken away");
    let of =
        |amount| asked_at(110, &shown(amount, b"one"), &[bid(amount, b"one", first)], &[opened(amount, first, 50)]);
    assert!(of(50) && !of(60), "over its deposit");
    assert!(!of(41), "between two ticks");
    let more = [opened(40, first, 50), stands(50, first, 9)];
    assert!(
        !asked_at(110, &shown(40, b"one"), &[bid(40, b"one", first), at(fee, 10)], &more),
        "a standing bid with it"
    );
    // A copy of a bid that lies elsewhere moves no coin of the contract's.
    let copy = [elsewhere(bid(40, b"one", first)), at(contract, 9)];
    assert!(!asked_at(110, &shown(40, b"one"), &copy, &[opened(40, first, 50)]), "a bid that lies elsewhere opened");
    // Only the height is left to refuse it, so the bidder who came late is not blamed.
    let late = auction_says(206, &shown(40, b"one"), &[bid(40, b"one", first)], &[opened(40, first, 50)]);
    assert_eq!(late, crate::Answer::NotHere);

    // Never opened: the bid is the last coin spent, after the caller's own.
    let forfeit = |height: u64, [back, kept]: [Coin; 2]| {
        asked_at(height, &place(1), &[at(fee, 9), bid(20, b"two", second)], &[at(fee, 8), back, kept])
    };
    assert!(!forfeit(206, [laden(at(second, 40)), at(seller, 10)]), "its bidder paid a laden coin");
    assert!(!forfeit(206, [at(second, 40), laden(at(seller, 10))]), "the seller paid a laden coin");
    assert!(forfeit(206, [at(second, 40), at(seller, 10)]), "once the openings end");
    assert!(!forfeit(205, [at(second, 40), at(seller, 10)]), "before");
    assert!(!forfeit(206, [at(second, 39), at(seller, 10)]), "its bidder short");
    assert!(!forfeit(206, [at(second, 41), at(seller, 9)]), "the seller short");
    assert!(!forfeit(206, [at(fee, 40), at(seller, 10)]), "to another than its bidder");
    assert!(!forfeit(206, [at(second, 40), at(fee, 10)]), "what is kept to another than the seller");
    let more = [stands(50, fee, 8), at(second, 40), at(seller, 10)];
    let spent = [at(fee, 9), bid(20, b"two", second)];
    assert!(!asked_at(206, &place(1), &spent, &more), "a standing bid with it");
    let copy = [at(contract, 9), elsewhere(bid(20, b"two", second))];
    assert!(
        !asked_at(206, &place(1), &copy, &[at(fee, 8), at(second, 40), at(seller, 10)]),
        "a bid that lies elsewhere"
    );
    // The seller's offer, at a price of what is kept, is content with the coin the seller is owed for the bid.
    let offer = kit::offer((&seller, &[0; 64]), 10);
    let offered = keys::t_contract(&offer);
    let spent = [bid(20, b"two", second), item(offered, 20), at(fee, 9)];
    let made = [at(second, 40), at(seller, 10), item(fee, 20), at(fee, 8)];
    assert!(asked(&offer, &offered, 206, &place(1), &spent, &made), "the offer's yes");
    assert!(!asked_at(206, &place(0), &spent, &made), "one coin for the seller answers two contracts");
}

#[test]
fn a_sealed_auction_gives_the_thing_to_the_best_opened_and_the_others_their_coins() {
    let (contract, seller, first, second, fee) = ([8; 48], [1; 48], [2; 48], [3; 48], [6; 48]);
    let (code, thing, ..) = auctioned();
    let item = |t_addr: TAddr, value| Coin { carries: Some(thing.clone()), ..at(t_addr, value) };

    // The best opened is put up in place of the standing bid; one that is no more is not.
    let beats = |spent: [Coin; 2], made: &[Coin]| asked_at(120, &place(0), &spent, made);
    let up = || [opened(40, first, 50), stands(30, seller, 30)];
    assert!(beats(up(), &[stands(40, first, 50), at(seller, 30)]), "the one beaten has its coins again");
    assert!(!beats(up(), &[stands(40, first, 50), at(seller, 29)]), "the one beaten short");
    assert!(!beats(up(), &[stands(40, first, 50), at(fee, 30)]), "paid to another");
    assert!(!beats(up(), &[stands(40, first, 50), laden(at(seller, 30))]), "the one beaten paid a laden coin");
    assert!(!beats(up(), &[stands(50, first, 50), at(seller, 30)]), "not as opened");
    assert!(!beats(up(), &[stands(40, second, 50), at(seller, 30)]), "as another's");
    assert!(!beats(up(), &[stands(40, first, 49), at(seller, 30)]), "with less");
    assert!(!beats(up(), &[opened(40, first, 50), at(seller, 30)]), "left with none standing");
    let tie = [opened(40, second, 50), stands(40, first, 50)];
    assert!(!beats(tie, &[stands(40, second, 50), at(first, 50)]), "the same amount beats nothing");
    let sealed = [bid(40, b"one", first), stands(30, seller, 30)];
    assert!(!beats(sealed, &[stands(40, first, 50), at(seller, 30)]), "a bid not opened");
    assert!(!beats(up(), &[elsewhere(stands(40, first, 50)), at(seller, 30)]), "the standing bid taken away");
    assert!(!beats(up(), &[stands(40, first, 50), at(seller, 30), stands(50, fee, 9)]), "two standing");
    let copies = [
        [elsewhere(opened(40, first, 50)), stands(30, seller, 30), at(contract, 9)],
        [opened(40, first, 50), elsewhere(stands(30, seller, 30)), at(contract, 9)],
    ];
    for copy in &copies {
        assert!(!asked_at(120, &place(0), copy, &[stands(40, first, 50), at(seller, 30)]), "one that lies elsewhere");
    }

    let returned = |height: u64, spent: Coin, made: &[Coin]| asked_at(height, &place(0), &[spent, at(fee, 9)], made);
    assert!(returned(231, opened(20, second, 50), &[at(second, 50), at(fee, 8)]), "an opened bid's coins, whole");
    assert!(!returned(230, opened(20, second, 50), &[at(second, 50), at(fee, 8)]), "before the end");
    assert!(!returned(231, opened(20, second, 50), &[at(second, 49), at(fee, 9)]), "short");
    assert!(!returned(231, opened(20, second, 50), &[laden(at(second, 50)), at(fee, 8)]), "in a laden coin");
    assert!(!returned(231, opened(20, second, 50), &[at(fee, 50), at(fee, 8)]), "to another");
    assert!(!returned(231, stands(40, first, 50), &[at(first, 50), at(fee, 8)]), "the standing bid alone");
    assert!(!returned(231, item(contract, 20), &[item(seller, 20), at(fee, 8)]), "the thing alone");
    assert!(!returned(231, opened(20, second, 50), &[at(second, 50), stands(50, fee, 8)]), "a standing bid with it");
    let copy = [elsewhere(opened(20, second, 50)), at(contract, 9)];
    assert!(!asked_at(231, &place(0), &copy, &[at(second, 50), at(fee, 8)]), "an opened bid that lies elsewhere");

    let ends = |height: u64, made: &[Coin]| {
        asked_at(height, &place(0), &[stands(40, first, 50), item(contract, 20), at(fee, 9)], made)
    };
    assert!(ends(231, &[item(first, 30), at(seller, 40), at(fee, 9)]), "by anyone, from the end");
    assert!(!ends(230, &[item(first, 30), at(seller, 40), at(fee, 9)]), "before the end");
    assert!(!ends(231, &[item(second, 30), at(seller, 40), at(fee, 9)]), "the thing to another");
    assert!(!ends(231, &[item(first, 30), at(seller, 39), at(fee, 10)]), "the seller short");
    assert!(!ends(231, &[item(first, 30), laden(at(seller, 40)), at(fee, 9)]), "the seller paid a laden coin");
    assert!(!ends(231, &[item(first, 29), at(seller, 40), at(fee, 10)]), "the bidder short");
    assert!(!ends(231, &[at(first, 30), at(seller, 40), at(fee, 9)]), "the coin without the thing");
    assert!(!ends(231, &[item(first, 30), at(fee, 40), at(fee, 9)]), "the amount to another");
    assert!(!ends(231, &[item(first, 30), at(seller, 40), stands(50, fee, 9)]), "a standing bid with it");
    let copies = [
        [elsewhere(stands(40, first, 50)), item(contract, 20), at(contract, 9)],
        [stands(40, first, 50), item(fee, 20), at(contract, 9)],
        [stands(40, first, 50), at(contract, 20), item(fee, 9)],
    ];
    for copy in &copies {
        assert!(!asked_at(231, &place(0), copy, &[item(first, 30), at(seller, 40)]), "one that lies elsewhere");
    }
    let by_opened = [opened(40, first, 50), item(contract, 20)];
    assert!(!asked_at(231, &place(0), &by_opened, &[item(first, 30), at(seller, 40)]), "by a bid never put up");
    let three = [stands(40, first, 50), item(contract, 20), at(contract, 9)];
    assert!(!asked_at(231, &place(0), &three, &[item(first, 30), at(seller, 40), at(fee, 9)]), "a third coin");
    assert!(code.len() < 3_500, "{} bytes", code.len());
}

#[test]
fn a_sealed_auction_on_terms_that_are_a_trap_is_not_made() {
    let (_, thing, born_of, terms) = auctioned();
    let made_of = |terms| kit::sealed(&[1; 48], &thing, (&born_of.0, born_of.1), terms).is_some();
    assert!(made_of(kit::Sealed { kept: 50, ..terms }) && !made_of(kit::Sealed { kept: 51, ..terms }), "no way out");
    assert!(!made_of(kit::Sealed { kept: 0, ..terms }), "nothing lost by not opening");
    assert!(!made_of(kit::Sealed { reveal: 99, ..terms }), "too few blocks to open in");
    assert!(!made_of(kit::Sealed { settle: 24, ..terms }), "lower bids could outlast the best");
    assert!(!made_of(kit::Sealed { tick: 0, ..terms }), "no amount is a multiple of it");
    let ticks = |tick| made_of(kit::Sealed { tick, ..terms });
    assert!(ticks(50) && !ticks(51), "no amount within the deposit is one but 0");
    assert!(!made_of(kit::Sealed { close: u64::MAX, ..terms }), "no such height");
    let lasts = |reveal, settle| made_of(kit::Sealed { reveal, settle, ..terms });
    assert!(lasts(100, 8_540) && lasts(8_615, 25), "30 days");
    assert!(!lasts(100, 8_541) && !lasts(8_616, 25) && !lasts(u64::MAX, 25), "deposits held for longer");
}

/// A contract's address is the hash of its code, so code that changes by a byte moves every contract made after it to
/// another address: a change here is meant, and said in the release.
#[test]
fn each_contract_s_code_is_as_it_was() {
    let (a, b, one, two, three) = ([1; 48], [2; 48], [3; 64], [4; 64], [5; 64]);
    let (name, step) = ([6; 16], NonZeroU64::new(7).unwrap());
    let thing = Asset::Object { issuer: [8; 48], marks: 0, data: b"one".to_vec() };
    let terms = kit::Sealed { close: 100, reveal: 100, settle: 25, deposit: 50, tick: 10, kept: 10 };
    let codes = [
        ("escrow", kit::escrow((&a, &one), (&b, &two), &three, 100)),
        ("held", kit::held(&a, &one, 100)),
        ("recurring", kit::recurring(&one, &two, 10, 20)),
        ("offer", kit::offer((&a, &one), 10)),
        ("in parts", kit::offer_in_parts((&a, &one), 10, FIVE)),
        ("to one", kit::offer_to((&a, &one), &b, 10)),
        ("payout", kit::payout(&one, &name, (0, 0), 10)),
        ("token", kit::token(&one, &name, (0, 0), 10, (&two, 1))),
        ("receipt", kit::receipt(&one)),
        ("pass", kit::pass(&one, 10, 20)),
        ("draw", kit::draw(&one, NonZeroU8::new(6).unwrap(), 20)),
        ("recipe", kit::recipe(&one, &[6; 18], &[7; 18], step, 2)),
        ("lent", kit::lent(&a, &b, 100)),
        ("auction", kit::auction(&a, &thing, (&two, 1), 100, step)),
        ("sealed", kit::sealed(&a, &thing, (&two, 1), terms).unwrap()),
    ];
    let first = |code: &[u8]| u64::from_be_bytes(*keys::t_contract(code).first_chunk().unwrap());
    let found = codes.map(|(name, code)| (name, first(&code)));
    #[rustfmt::skip]
    let known = [
        ("escrow",    0x3050_b227_78d2_bb28),
        ("held",      0xe682_4559_bfb9_1af1),
        ("recurring", 0x28c1_caa3_9e17_6cd5),
        ("offer",     0x6949_0d9a_0a90_337b),
        ("in parts",  0xf530_7126_7a78_b8f9),
        ("to one",    0xcff2_8ad0_2fbc_5b50),
        ("payout",    0x01b1_446a_d68e_fb54),
        ("token",     0x5c9e_69be_0ff7_008d),
        ("receipt",   0x5c9a_f8d4_bb0a_0b06),
        ("pass",      0x6b55_a9c1_54b5_fa85),
        ("draw",      0x09a5_fb5d_e1eb_06a0),
        ("recipe",    0xb46c_90c2_c6ca_00d5),
        ("lent",      0x4787_0dc9_e4d8_9fd3),
        ("auction",   0xb2d2_af9a_5b31_b59e),
        ("sealed",    0x09cf_ee88_eebf_04eb),
    ];
    assert_eq!(found, known, "{found:#018x?}");
}
