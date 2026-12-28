//! What a node or a wallet keeps of the relays' blocks as bytes, little-endian, each list after its length as a `u64`.
//! The bytes are its own, not a peer's: reading them checks that they parse, not that a chain could have made them.

use super::{Draw, Links, Voter, Voters};

pub(crate) fn take<const N: usize>(b: &mut &[u8]) -> Option<[u8; N]> {
    let (first, rest) = b.split_first_chunk()?;
    *b = rest;
    Some(*first)
}

pub(crate) fn number(b: &mut &[u8]) -> Option<u64> {
    take(b).map(u64::from_le_bytes)
}

pub(crate) fn numbers(b: &mut Vec<u8>, numbers: &[u64]) {
    b.extend(numbers.iter().flat_map(|n| n.to_le_bytes()));
}

pub(crate) fn list<T>(
    b: &mut Vec<u8>,
    items: impl IntoIterator<Item = T, IntoIter: ExactSizeIterator>,
    put: impl Fn(&mut Vec<u8>, T),
) {
    let items = items.into_iter();
    numbers(b, &[items.len() as u64]);
    items.for_each(|item| put(b, item));
}

pub(crate) fn listed<T, All: FromIterator<T>>(b: &mut &[u8], read: impl Fn(&mut &[u8]) -> Option<T>) -> Option<All> {
    (0..number(b)?).map(|_| read(b)).collect()
}

/// An `Option` is a list of none or one.
pub(crate) fn maybe<T>(b: &mut &[u8], read: impl Fn(&mut &[u8]) -> Option<T>) -> Option<Vec<T>> {
    listed(b, read).filter(|all: &Vec<T>| all.len() <= 1)
}

pub(crate) fn relays(b: &mut Vec<u8>, relays: &[Voter]) {
    list(b, relays, |b, (name, coins)| b.extend([&name[..], &coins.to_le_bytes()].concat()));
}

pub(crate) fn read_relays(b: &mut &[u8]) -> Option<Vec<Voter>> {
    listed(b, |b| Some((take(b)?, number(b)?)))
}

impl Links {
    pub(crate) fn put(&self, b: &mut Vec<u8>) {
        numbers(b, &[self.from, self.until, self.last.0]);
        b.extend(self.last.1);
    }

    pub(crate) fn get(b: &mut &[u8]) -> Option<Links> {
        Some(Links { from: number(b)?, until: number(b)?, last: (number(b)?, take(b)?) })
    }
}

impl Draw {
    pub(crate) fn put(&self, b: &mut Vec<u8>) {
        b.extend(self.value);
        list(b, &self.past, Vec::extend);
        numbers(b, &[self.place, self.unread]);
    }

    pub(crate) fn get(b: &mut &[u8]) -> Option<Draw> {
        Some(Draw { value: take(b)?, past: listed(b, take)?, place: number(b)?, unread: number(b)? })
    }
}

impl Voters {
    pub(crate) fn put(&self, b: &mut Vec<u8>) {
        list(b, &self.0, |b, (list, stood)| {
            relays(b, list);
            numbers(b, &[*stood]);
        });
    }

    pub(crate) fn get(b: &mut &[u8]) -> Option<Voters> {
        listed(b, |b| Some((read_relays(b)?, number(b)?))).map(Voters)
    }
}
