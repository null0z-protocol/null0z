//! A market where tokens and objects are for sale at a price in coins. The market holds what is for sale, and nobody holds
//! the market: a thing leaves it for its price, which goes to whoever sells it, or back to them.
//!
//! A call's words are a byte for what is wanted, and then:
//!
//! | Words | Given | |
//! |---|---|---|
//! | 0, the price (8), 0 or 1 | one thing | it is for sale |
//! | 1, who sells it (48), the thing | the price | it is the caller's |
//! | 2, 0 or 1, the thing | nothing | whoever sells it has it back |
//!
//! No contract can tell a person's address from another contract's, and coins paid to a contract's lie there for good. So
//! whoever sells says which they are: 1 is a contract, and then its price, or the thing if it takes that back, comes to it
//! with a call that has the same words as the market's own. A person who says 1 cannot be paid, so nobody can buy the thing,
//! and takes it back by saying 0. A contract that says 0 loses the price.

#![no_std]

extern crate alloc;

use alloc::vec::Vec;
use chain::{Address, Call, LEAST, Thing, call as calls, get, hash, number, pay, set, take};

chain::program!(market);

fn market(call: &Call) -> Option<()> {
    let words = &mut &call.words[..];
    match (take(words)?, &call.gives[..]) {
        ([0], [thing]) => {
            let (key, price, [program]) = (key(&call.by, thing), number(words)?, take(words)?);
            (price >= LEAST && program < 2 && get(&key).is_none()).then_some(())?;
            // The coins under it go with it again.
            set(&key, &[&price.to_le_bytes()[..], &call.coins.to_le_bytes(), &[program]].concat());
        }
        ([1], []) => {
            let (seller, thing) = (take(words)?, Thing::decode(words)?);
            let (price, coins, program) = sale(&seller, &thing)?;
            (call.coins == price).then_some(())?;
            pay(None, coins, Some(&thing));
            if program { calls(&seller, price, &[], &call.words) } else { pay(Some(&seller), price, None) }
        }
        ([2], []) => {
            // Said again, so that a thing sold by the wrong word is not here for good.
            let ([program], thing) = (take(words)?, Thing::decode(words)?);
            let (_, coins, _) = sale(&call.by, &thing)?;
            (call.coins == 0 && program < 2).then_some(())?;
            let program = program == 1;
            if program { calls(&call.by, coins, &[thing], &call.words) } else { pay(None, coins, Some(&thing)) }
        }
        _ => return None,
    }
    words.is_empty().then_some(())
}

/// Ends the sale of a thing, and gives its price, the coins under it and whether a contract sells it.
fn sale(seller: &Address, thing: &Thing) -> Option<(u64, u64, bool)> {
    let key = key(seller, thing);
    let sale = get(&key)?;
    let sale = &mut &sale[..];
    set(&key, b"");
    Some((number(sale)?, number(sale)?, take(sale)? == [1]))
}

/// What a sale is kept under: a thing is longer than a value may be, so whoever wants it says what it is. No key of a
/// contract's may begin with 0, as a hash does now and then.
fn key(seller: &Address, thing: &Thing) -> Vec<u8> {
    [&b"sale"[..], &hash(&[&seller[..], &thing.encode()].concat())].concat()
}
