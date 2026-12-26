//! A token of which there are never more than was said at first. Whoever put the contract on the chain makes them, all at
//! once or bit by bit, for whom they like, and nobody makes one more.
//!
//! The first call's words: the token's name (16), its places (1) and how many there may be (8). Every other's: how many
//! (8) and for whom (48), with the coins that lie under them. That is a person's address: what is made for a contract's
//! lies there for good.

#![no_std]

use chain::{Call, DEPOSIT, Thing, Token, get, issue, number, set, take};

chain::program!(token);

fn token(call: &Call) -> Option<()> {
    let words = &mut &call.words[..];
    let Some(rules) = get(b"rules") else {
        let (name, places, most) = (take::<16>(words)?, take::<1>(words)?, take::<8>(words)?);
        set(b"rules", &[&call.by[..], &name, &places, &most].concat());
        return (words.is_empty() && call.coins == 0 && call.gives.is_empty()).then_some(());
    };
    let rules = &mut &rules[..];
    let (maker, name, [places], left) = (take(rules)?, take(rules)?, take(rules)?, number(rules)?);
    let (amount, to) = (number(words)?, take(words)?);
    let paid = call.coins == DEPOSIT && call.gives.is_empty();
    (call.by == maker && words.is_empty() && paid).then_some(())?;

    let left = left.checked_sub(amount)?;
    set(b"rules", &[&maker[..], &name, &[places], &left.to_le_bytes()].concat());
    issue(Some(&to), DEPOSIT, &Thing::Token(Token { issuer: call.me, name, marks: 0, places }, amount));
    Some(())
}
