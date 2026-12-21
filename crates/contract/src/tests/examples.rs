//! Four contracts written in the code, to show its instructions are enough for them: an offer, a signed slip with a
//! cap, a token with a most, and an object changed by a rule. Code has no loop: a rule over every coin of the
//! transaction, however many, is a count or a sum over them all, so none of the four fixes how many coins there are.

use super::*;
use tx::Token;

const CONTRACT: TAddr = [8; 48];
const TX: Digest = [9; 64];

fn must(pieces: &[Vec<u8>]) -> Vec<u8> {
    [pieces.concat(), vec![op::MUST]].concat()
}

/// `body`, run only where `truth` leaves 1.
fn when(truth: &[Vec<u8>], body: &[Vec<u8>]) -> Vec<u8> {
    let body = body.concat();
    [truth.concat(), vec![op::NOT], skip(op::SKIP_IF, u16::try_from(body.len()).unwrap()), body].concat()
}

/// Reads one thing of the coin at `place` among those spent (0) or made (1).
fn of(read: u8, list: u8, place: u64) -> Vec<u8> {
    [number(place), vec![read, list]].concat()
}

fn arg(place: u64) -> Vec<u8> {
    [number(place), vec![op::ARG]].concat()
}

fn args_are(n: u64) -> Vec<Vec<u8>> {
    vec![vec![op::ARGS], number(n), vec![op::SAME]]
}

/// The 8 bytes at `from` of what is on top, as a number.
fn number_at(from: u64) -> Vec<u8> {
    [number(from), number(8), vec![op::PART, op::AS_NUMBER]].concat()
}

/// The word a person signs to this contract for this transaction: both, hashed.
fn word() -> Vec<u8> {
    vec![op::CONTRACT, op::TX, op::JOIN, op::HASH]
}

/// Refuses unless argument 1 is the key that hashes to `key` and argument 0 its signature over [`word`].
fn signed_by(key: &Digest) -> Vec<u8> {
    [must(&[arg(1), vec![op::HASH], bytes(key), vec![op::SAME]]), must(&[arg(1), word(), arg(0), vec![op::SIGNED]])]
        .concat()
}

fn signer(seed: u8) -> (keys::Spend, Digest) {
    let keys = keys::transparent(&[seed; 32], 0);
    let key = hash(Tag::Contract, &[keys.ml_dsa.verification_key.as_ref()]);
    (keys, key)
}

/// A signer's two arguments, over a transaction of this contract or another.
fn says(keys: &keys::Spend, tx: &Digest) -> Vec<Vec<u8>> {
    let word = hash(Tag::Contract, &[&[&CONTRACT[..], &tx[..]].concat()]);
    vec![keys::contract_sign(keys, &word, [1; 32]).to_vec(), keys.ml_dsa.verification_key.as_ref().to_vec()]
}

fn asked(code: &[u8], args: &[Vec<u8>], spent: &[Coin], made: &[Coin]) -> bool {
    allows(code, &Call { contract: &CONTRACT, args, tx: &TX, first: 7, height: 9, spent, made, block: &|_| None })
}

fn carrying(owner: u8, asset: Asset) -> Coin {
    Coin { carries: Some(asset), ..coin(owner, 1_000) }
}

fn token(amount: u64) -> Asset {
    Asset::Token(Token { issuer: CONTRACT, name: *b"points\0\0\0\0\0\0\0\0\0\0", marks: 0 }, amount)
}

/// The name and marks of this contract's token, as the instructions that count it take them.
fn points() -> Vec<u8> {
    let all = token(1).encode();
    bytes(&all[49..all.len() - 8])
}

/// A count or a sum over the coins spent (0) or made (1).
fn over(read: u8, list: u8) -> Vec<u8> {
    if read == op::OF || read == op::TOTAL { [points(), vec![read, list]].concat() } else { vec![read, list] }
}

fn is(n: u64) -> Vec<u8> {
    [number(n), vec![op::SAME]].concat()
}

fn object(issuer: TAddr, data: &[u64]) -> Asset {
    Asset::Object { issuer, marks: 0, data: data.iter().flat_map(|n| n.to_le_bytes()).collect() }
}

/// Refuses unless the coin at `place` of `list` carries an object of this contract of `fields` numbers; leaves its
/// bytes, where number `n` lies at `52 + 8 * n`.
fn object_at(list: u8, place: u64, fields: u16) -> Vec<u8> {
    let after = [&[0][..], &(fields * 8).to_le_bytes()].concat();
    let ours = [bytes(&[1]), vec![op::CONTRACT, op::JOIN], bytes(&after), vec![op::JOIN, op::SAME]];
    let long = [vec![op::COPY, 0, op::LENGTH], number(52 + 8 * u64::from(fields)), vec![op::SAME]];
    let front = [vec![op::COPY, 0], number(0), number(52), vec![op::PART]];
    [of(op::CARRIES, list, place), must(&long), must(&[front.concat(), ours.concat()])].concat()
}

/// An offer: coins wait at the contract's address. Whoever pays the seller the price takes one offer's coin; the
/// seller takes it back by a signed word. The buyer names the place of the offer's coin among those spent, and the
/// seller is paid by the coin made at that place: two offers' coins lie at two places, so one payment pays for one
/// offer, whatever other contract the transaction calls. Without the count of the contract's coins spent, a buyer
/// would take every offer of this code's for one price.
#[test]
fn an_offer_is_bought_one_at_a_time_or_taken_back_by_its_seller() {
    let (seller, key) = signer(3);
    let offer_at = |price: u64| {
        let buy = [
            must(&[over(op::HELD, 0), is(1)]),
            [arg(0), vec![op::AS_NUMBER]].concat(),
            must(&[vec![op::COPY, 0, op::ADDRESS, 0, op::CONTRACT, op::SAME]]),
            must(&[vec![op::COPY, 0, op::ADDRESS, 1], bytes(&[3; 48]), vec![op::SAME]]),
            must(&[vec![op::COINS, 1], number(price), vec![op::LESS, op::NOT]]),
        ];
        code(&[when(&args_are(1), &buy), when(&[args_are(1).concat(), vec![op::NOT]], &[signed_by(&key)])])
    };
    let offer = offer_at(30);
    let at = |place: u64| vec![place.to_le_bytes().to_vec()];
    let (waits, buyers) = (|| coin(8, 100), || coin(5, 40));
    assert!(asked(&offer, &at(0), &[waits(), buyers()], &[coin(3, 30), coin(5, 109)]));
    assert!(asked(&offer, &at(1), &[buyers(), waits(), buyers()], &[coin(5, 1), coin(3, 30), coin(5, 148)]));
    assert!(!asked(&offer, &at(0), &[buyers(), waits()], &[coin(3, 30), coin(5, 109)]), "a place not the offer's");
    assert!(!asked(&offer, &at(0), &[waits(), buyers()], &[coin(3, 29), coin(5, 110)]), "under the price");
    assert!(!asked(&offer, &at(0), &[waits(), buyers()], &[coin(5, 30), coin(3, 109)]), "paid at another place");
    assert!(!asked(&offer, &at(0), &[waits(), buyers(), waits()], &[coin(3, 30), coin(5, 209)]), "two for one price");
    assert!(!asked(&offer, &[], &[waits(), buyers()], &[coin(3, 30), coin(5, 109)]), "no place named");

    // Two offers of one seller under two codes: each is paid at its own coin's place, so one payment buys one.
    let (dear, other) = (offer_at(31), [9; 48]);
    let both = |dear_at: u64, paid: &[Coin]| {
        let spent = [waits(), Coin { t_addr: other, ..coin(0, 100) }, buyers()];
        let call = |code: &[u8], contract: &TAddr, place: u64| {
            allows(
                code,
                &Call {
                    contract,
                    args: &at(place),
                    tx: &TX,
                    first: 7,
                    height: 9,
                    spent: &spent,
                    made: paid,
                    block: &|_| None,
                },
            )
        };
        call(&offer, &CONTRACT, 0) && call(&dear, &other, dear_at)
    };
    assert!(both(1, &[coin(3, 30), coin(3, 31), coin(5, 179)]), "each paid");
    assert!(!both(1, &[coin(3, 31), coin(5, 30), coin(5, 179)]), "one payment for two offers");
    assert!(!both(0, &[coin(3, 31), coin(5, 30), coin(5, 179)]), "the second names the first's place");
    assert!(asked(&offer, &says(&seller, &TX), &[waits()], &[coin(3, 99)]));
    assert!(!asked(&offer, &says(&seller, &[5; 64]), &[waits()], &[coin(3, 99)]), "a word for another transaction");
    assert!(!asked(&offer, &says(&signer(4).0, &TX), &[waits()], &[coin(4, 99)]), "not the seller");
    assert!(offer.len() < 400, "{} bytes", offer.len());
}

/// A signed payout with a cap: a named key says who is paid, in as many coins as it likes, and the code says how
/// much at most in all. So one slip pays one person or a batch of them, under one cap.
#[test]
fn a_slip_pays_whom_its_key_signed_and_no_more_than_the_cap_in_all() {
    let (named, key) = signer(7);
    let slip = code(&[
        signed_by(&key),
        must(&[over(op::TOTAL, 1), number(501), vec![op::LESS]]),
        must(&[over(op::OURS, 1), over(op::OF, 1), vec![op::SAME]]),
    ]);
    let pays = |made: &[Coin]| asked(&slip, &says(&named, &TX), &[coin(5, 9)], made);
    let paid = |amount| carrying(5, token(amount));
    assert!(pays(&[paid(500), coin(5, 1)]) && pays(&[paid(1)]));
    assert!(pays(&[paid(100), paid(150), coin(5, 1), paid(250)]), "a batch");
    assert!(!pays(&[paid(501), coin(5, 1)]), "over the cap");
    assert!(!pays(&[paid(100), paid(150), coin(5, 1), paid(251)]), "a batch over the cap");
    assert!(!pays(&[paid(u64::MAX), paid(1)]), "a sum past what a number holds");
    assert!(!pays(&[paid(100), carrying(5, object(CONTRACT, &[1]))]), "an object made with it");
    let other = Asset::Token(Token { issuer: CONTRACT, name: [7; 16], marks: 0 }, 5);
    assert!(!pays(&[paid(100), carrying(5, other)]), "a token of another name");
    let made = || [paid(500), coin(5, 1)];
    assert!(!asked(&slip, &says(&signer(4).0, &TX), &[coin(5, 9)], &made()), "another key");
    assert!(!asked(&slip, &says(&named, &[5; 64]), &[coin(5, 9)], &made()), "a slip of another transaction");
    assert!(slip.len() < 400, "{} bytes", slip.len());
}

/// A token with a most. The count of what was issued is an object at the contract's own address. It is made once,
/// by the transaction that spends one coin the code names, and every issue spends it and makes it again, higher by
/// all the issue made: so no key, the named one included, issues past the most, in one coin or in a batch.
#[test]
fn a_token_is_issued_up_to_its_most_and_its_count_is_born_once() {
    let (named, key) = signer(7);
    let born_of = ([6; 64], 2u32);
    let count_made = [must(&[of(op::ADDRESS, 1, 0), vec![op::CONTRACT, op::SAME]]), object_at(1, 0, 1)];
    let birth = [
        must(&[number(0), vec![op::FROM], bytes(&[&born_of.0[..], &born_of.1.to_le_bytes()].concat()), vec![op::SAME]]),
        count_made.concat(),
        must(&[number_at(52), is(0)]),
        must(&[over(op::OURS, 1), is(1)]),
    ];
    let issue = [
        signed_by(&key),
        must(&[over(op::HELD, 0), is(1)]),
        must(&[of(op::ADDRESS, 0, 0), vec![op::CONTRACT, op::SAME]]),
        [object_at(0, 0, 1), number_at(52), over(op::TOTAL, 1), vec![op::ADD]].concat(),
        [count_made.concat(), number_at(52)].concat(),
        must(&[vec![op::COPY, 0], number(1_001), vec![op::LESS]]),
        must(&[vec![op::SAME]]),
        must(&[over(op::OF, 1), number(1), vec![op::ADD], over(op::OURS, 1), vec![op::SAME]]),
    ];
    let most = code(&[when(&args_are(0), &birth), when(&[args_are(0).concat(), vec![op::NOT]], &issue)]);
    let count = |issued| carrying(8, object(CONTRACT, &[issued]));
    let first = |from| Coin { from: Some(from), ..coin(5, 9) };
    assert!(asked(&most, &[], &[first(born_of)], &[count(0), coin(5, 1)]));
    assert!(!asked(&most, &[], &[first(([6; 64], 3))], &[count(0), coin(5, 1)]), "another coin");
    assert!(!asked(&most, &[], &[first(born_of)], &[count(7), coin(5, 1)]), "a count that begins above 0");
    assert!(!asked(&most, &[], &[first(born_of)], &[count(0), count(0)]), "two counts");
    assert!(!asked(&most, &[], &[first(born_of)], &[count(0), carrying(5, token(9))]), "tokens at its birth");
    let paid = |amount| carrying(5, token(amount));
    let issues = |before, made: &[Coin]| asked(&most, &says(&named, &TX), &[count(before), coin(5, 9)], made);
    assert!(issues(0, &[count(400), paid(400), coin(5, 1)]) && issues(400, &[count(1_000), paid(600)]));
    assert!(issues(400, &[count(1_000), paid(100), coin(5, 1), paid(200), paid(300)]), "a batch");
    assert!(!issues(400, &[count(1_001), paid(601)]), "past the most");
    assert!(!issues(400, &[count(1_001), paid(300), paid(301)]), "a batch past the most");
    assert!(!issues(400, &[count(400), paid(600)]), "a count left as it was");
    assert!(!issues(400, &[count(900), paid(500), paid(100)]), "a coin of the batch not counted");
    assert!(!issues(400, &[count(500), paid(100), count(0)]), "a second count");
    let made = || [count(400), paid(400), coin(5, 1)];
    let forged = carrying(8, object([4; 48], &[0]));
    assert!(!asked(&most, &says(&named, &TX), &[forged, coin(5, 9)], &made()), "a count of another's making");
    let elsewhere = Coin { t_addr: [5; 48], ..count(0) };
    assert!(!asked(&most, &says(&named, &TX), &[elsewhere, coin(5, 9)], &made()), "a count not at the contract");
    assert!(!asked(&most, &says(&signer(4).0, &TX), &[count(0), coin(5, 9)], &made()), "another key");
    assert!(most.len() < 1_000, "{} bytes", most.len());
}

/// An object changed by a rule and by no key: its holder spends it and makes it again at the same address with its
/// second number one higher, up to 7. Its first number is not theirs to change.
#[test]
fn an_object_is_changed_as_its_rule_allows_by_whoever_holds_it() {
    let rule = code(&[
        must(&[over(op::OURS, 0), is(1)]),
        must(&[over(op::OURS, 1), is(1)]),
        must(&[of(op::ADDRESS, 0, 0), of(op::ADDRESS, 1, 0), vec![op::SAME]]),
        [object_at(0, 0, 2), object_at(1, 0, 2)].concat(),
        must(&[vec![op::COPY, 1], number_at(52), vec![op::COPY, 1], number_at(52), vec![op::SAME]]),
        [number_at(60), vec![op::SWAP], number_at(60), number(1), vec![op::ADD]].concat(),
        must(&[vec![op::COPY, 0], number(8), vec![op::LESS]]),
        must(&[vec![op::SAME]]),
    ]);
    let thing = |owner, number, level| carrying(owner, object(CONTRACT, &[number, level]));
    let grows = |before: Coin, after: Coin| asked(&rule, &[], &[before, coin(5, 9)], &[after, coin(5, 8)]);
    assert!(grows(thing(5, 41, 0), thing(5, 41, 1)) && grows(thing(5, 41, 6), thing(5, 41, 7)));
    assert!(!grows(thing(5, 41, 7), thing(5, 41, 8)), "past 7");
    assert!(!grows(thing(5, 41, 2), thing(5, 41, 2)) && !grows(thing(5, 41, 2), thing(5, 41, 4)), "not by one");
    assert!(!grows(thing(5, 41, 2), thing(5, 42, 3)), "another number");
    assert!(!grows(thing(5, 41, 2), thing(6, 41, 3)), "to another address");
    assert!(!grows(carrying(5, object([4; 48], &[41, 2])), thing(5, 41, 3)), "made from another's object");
    let made = [thing(5, 41, 3), coin(5, 1), coin(5, 1), thing(5, 77, 0)];
    assert!(!asked(&rule, &[], &[thing(5, 41, 2), coin(5, 9)], &made), "a second object, wherever it lies");
}

/// A draw: an object with the height it was made at and two choices. It settles where it lies into an object with one
/// of the two, drawn by the ID of the block [`WAIT`] above its making, which nobody knew when it was made. That
/// block is read for [`PAST`] blocks; a draw left longer is made again, by its holder, at the height of the block
/// that takes the transaction, give or take [`SLACK`], so its holder cannot choose a block already mined.
#[test]
fn a_draw_is_settled_by_a_block_nobody_chose_or_is_made_again() {
    const WAIT: u64 = 20;
    const SLACK: u64 = 3;
    let one_each = [must(&[over(op::OURS, 0), is(1)]), must(&[over(op::OURS, 1), is(1)])].concat();
    let stays = must(&[of(op::ADDRESS, 0, 0), of(op::ADDRESS, 1, 0), vec![op::SAME]]);
    let drawn = [
        [vec![op::COPY, 0], number_at(52), number(WAIT), vec![op::ADD, op::BLOCK]].concat(),
        vec![op::COPY, 1, op::JOIN, op::HASH],
        [number_at(0), number(2), vec![op::REM], number(8), vec![op::MUL], number(60), vec![op::ADD]].concat(),
        [number(8), vec![op::PART]].concat(),
    ];
    let settled = [
        [bytes(&[1]), vec![op::CONTRACT, op::JOIN], bytes(&[0, 16, 0]), vec![op::JOIN, op::SWAP, op::JOIN]].concat(),
        [bytes(&[0; 8]), vec![op::JOIN]].concat(),
        must(&[of(op::CARRIES, 1, 0), vec![op::SAME]]),
    ];
    let settle = [object_at(0, 0, 3), drawn.concat(), settled.concat()];
    let again = [
        [object_at(0, 0, 3), object_at(1, 0, 3)].concat(),
        must(&[[vec![op::COPY, 1], number(60), number(16), vec![op::PART]].concat().repeat(2), vec![op::SAME]]),
        number_at(52),
        must(&[vec![op::COPY, 0, op::HEIGHT], number(1), vec![op::ADD, op::LESS]]),
        must(&[number(SLACK + 1), vec![op::ADD, op::HEIGHT, op::SWAP, op::LESS]]),
        must(&[number_at(52), number(WAIT + PAST), vec![op::ADD, op::HEIGHT, op::LESS]]),
    ];
    let lottery =
        code(&[one_each, stays, when(&args_are(0), &settle), when(&[args_are(0).concat(), vec![op::NOT]], &again)]);
    let lies = |since: u64| carrying(5, object(CONTRACT, &[since, 111, 222]));
    let born = |choice: u64| carrying(5, object(CONTRACT, &[choice, 0]));
    // The chain as the state shows it: the block at 120 has an ID once buried and while kept.
    let asked_at = |height: u64, args: &[Vec<u8>], spent: Coin, made: Coin| {
        let block = |named: u64| (named == 120 && (120 + BURIED..=120 + PAST).contains(&height)).then_some([6; 64]);
        let (spent, made) = ([spent, coin(5, 9)], [made, coin(5, 8)]);
        let call =
            Call { contract: &CONTRACT, args, tx: &TX, first: 7, height, spent: &spent, made: &made, block: &block };
        allows(&lottery, &call)
    };
    let lot = hash(Tag::Contract, &[&[&[6; 64][..], &object(CONTRACT, &[100, 111, 222]).encode()].concat()]);
    let (choice, other) = if lot[0].is_multiple_of(2) { (111, 222) } else { (222, 111) };
    assert!(asked_at(126, &[], lies(100), born(choice)));
    assert!(!asked_at(126, &[], lies(100), born(other)), "the choice not drawn");
    assert!(!asked_at(125, &[], lies(100), born(choice)), "its block not yet buried");
    assert!(asked_at(120 + PAST, &[], lies(100), born(choice)) && !asked_at(121 + PAST, &[], lies(100), born(choice)));
    assert!(!asked_at(126, &[], lies(100), Coin { t_addr: [6; 48], ..born(choice) }), "settled to another");
    let anew = [vec![1]];
    let late = 121 + PAST;
    assert!(asked_at(late, &anew, lies(100), lies(late)) && asked_at(late, &anew, lies(100), lies(late - SLACK)));
    assert!(!asked_at(late, &anew, lies(100), lies(late - SLACK - 1)), "at a height whose block is known");
    assert!(!asked_at(late, &anew, lies(100), lies(late + 1)), "at a height not yet come");
    assert!(!asked_at(late - 1, &anew, lies(100), lies(late - 1)), "while its block is still read");
    let changed = carrying(5, object(CONTRACT, &[late, 111, 999]));
    assert!(!asked_at(late, &anew, lies(100), changed), "with another choice");
    assert!(lottery.len() < 600, "{} bytes", lottery.len());
}
