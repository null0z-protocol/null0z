//! A contract for the tests of others, which passes on what it is given.
//!
//! A call's words: the contract to call (48), the coins (8), how many words for it (2) and those; then, if it is to call that
//! contract back once when it is called by it, the coins and the words of that. Called without words, or by that contract, it
//! keeps what it is given.

#![no_std]

use chain::{Call, call as calls, get, number, set, take};

chain::program!(passes);

fn passes(call: &Call) -> Option<()> {
    if get(b"to").as_deref() == Some(&call.by[..]) {
        if let Some(back) = get(b"back") {
            set(b"back", b"");
            let back = &mut &back[..];
            calls(&call.by, number(back)?, &[], back);
        }
    } else if !call.words.is_empty() {
        let words = &mut &call.words[..];
        let (to, coins, long) = (take(words)?, number(words)?, u16::from_le_bytes(take(words)?));
        let (words, back) = words.split_at_checked(long.into())?;
        set(b"to", &to);
        set(b"back", back);
        calls(&to, coins, &call.gives, words);
    }
    Some(())
}
