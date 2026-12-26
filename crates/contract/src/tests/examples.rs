//! A contract written in the code, as a pattern any contract may follow, beside those of [`crate::kit`]: an object
//! changed by a rule. Code has no loop: a rule over every coin of the transaction, however many, is a count or a
//! sum over them all, so none of them fixes how many coins there are.

use super::*;

const CONTRACT: TAddr = [8; 48];
const TX: Digest = [9; 64];

fn must(pieces: &[Vec<u8>]) -> Vec<u8> {
    [pieces.concat(), vec![op::MUST]].concat()
}

/// Reads one thing of the coin at `place` among those spent (0) or made (1).
fn of(read: u8, list: u8, place: u64) -> Vec<u8> {
    [number(place), vec![read, list]].concat()
}

/// The 8 bytes at `from` of what is on top, as a number.
fn number_at(from: u64) -> Vec<u8> {
    [number(from), number(8), vec![op::PART, op::AS_NUMBER]].concat()
}

fn asked(code: &[u8], args: &[Vec<u8>], spent: &[Coin], made: &[Coin]) -> bool {
    allows(code, &Call { contract: &CONTRACT, args, tx: &TX, first: 7, height: 9, spent, made, block: &|_| None })
}

fn carrying(owner: u8, asset: Asset) -> Coin {
    Coin { carries: Some(asset), ..coin(owner, 1_000) }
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
    object_read(of(op::CARRIES, list, place), fields * 8)
}

/// Refuses unless what `read` leaves is an object of this contract with `long` bytes of data; leaves its bytes.
fn object_read(read: Vec<u8>, long: u16) -> Vec<u8> {
    let after = [&[0][..], &long.to_le_bytes()].concat();
    let ours = [bytes(&[1]), vec![op::CONTRACT, op::JOIN], bytes(&after), vec![op::JOIN, op::SAME]];
    let whole = [vec![op::COPY, 0, op::LENGTH], number(52 + u64::from(long)), vec![op::SAME]];
    let front = [vec![op::COPY, 0], number(0), number(52), vec![op::PART]];
    [read, must(&whole), must(&[front.concat(), ours.concat()])].concat()
}

/// An object changed by a rule and by no key: its holder spends it and makes it again at the same address with its
/// second number one higher, up to 7. Its first number is not theirs to change.
#[test]
fn an_object_is_changed_as_its_rule_allows_by_whoever_holds_it() {
    let rule = code(&[
        must(&[vec![op::OURS, 0], is(1)]),
        must(&[vec![op::OURS, 1], is(1)]),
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
