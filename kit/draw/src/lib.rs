//! Objects that are drawn by chance. One is closed at first and says at which height it was made; opened 6 heights later or
//! at any time after, it is what that height draws, which nobody could know when they asked for it.
//!
//! A call has no words. Given nothing but coins it makes a closed object on them, and given a closed one it opens it.
//!
//! | An object's bytes | |
//! |---|---|
//! | 0, its number (8), a height (8) | closed |
//! | 1, its number (8), the time it was opened (8), what was drawn (8) | open |

#![no_std]

extern crate alloc;

use alloc::vec::Vec;
use chain::{Call, Thing, chance, destroy, get, hash, issue, number, set, take};

chain::program!(draw);

fn draw(call: &Call) -> Option<()> {
    let data: Vec<u8> = match &call.gives[..] {
        [] => {
            let count = get(b"count").map_or(Some(0), |count| number(&mut &count[..]))?;
            set(b"count", &(count + 1).to_le_bytes());
            [&[0][..], &count.to_le_bytes(), &call.height.to_le_bytes()].concat()
        }
        [closed @ Thing::Object { data, .. }] => {
            let data = &mut &data[..];
            let ([0], count, height) = (take(data)?, take::<8>(data)?, number(data)?) else { return None };
            // Only what this contract made can it destroy: another's looks like it at most.
            destroy(closed);
            let drawn = hash(&[&chance(height)?[..], &count].concat());
            [&[1][..], &count, &call.time.to_le_bytes(), &drawn[..8]].concat()
        }
        _ => return None,
    };
    issue(None, call.coins, &Thing::Object { issuer: call.me, marks: 0, data });
    call.words.is_empty().then_some(())
}
