//! A relay's keys to the packets wrapped for it (`docs/network.md`, section 12). Each day it draws a new one and says
//! it in its notice; it still opens packets under the one before for two hours, for a wallet that read an older
//! notice. What a key opened is remembered for as long as the key is held, so a packet sent again is refused for as
//! long as it could be opened at all. A key that has opened `OPENED` packets opens no more and is turned at once:
//! forgetting the oldest would let a recorded packet open again once a flood pushed it out. A relay broken into then
//! opens a day and two hours of recorded packets.

use std::collections::HashSet;
use std::time::{Duration, Instant};

/// How long a key is the one others wrap with, and how long after that packets are still opened under it.
const DAY: Duration = Duration::from_hours(24);
const AFTER: Duration = Duration::from_hours(2);
/// The most packets one key opens. Provisional.
const OPENED: usize = 65_536;

/// The first bytes of a packet, its sealed secret's: they tell it from every other.
type First = [u8; 32];

/// A key, when it was drawn, and the packets it opened.
struct Key {
    opens: route::Keys,
    drawn: Instant,
    known: HashSet<First>,
}

impl Key {
    fn new(opens: route::Keys, drawn: Instant) -> Self {
        Self { opens, drawn, known: HashSet::new() }
    }

    /// Whether it has opened all it may.
    fn full(&self) -> bool {
        self.known.len() >= OPENED
    }

    /// Remembers a packet as opened. Says whether there was room.
    fn opened(&mut self, first: First) -> bool {
        !self.full() && self.known.insert(first)
    }
}

/// The key others wrap with now, and the one before while packets are still opened under it.
pub(crate) struct Onion {
    now: Key,
    before: Option<Key>,
}

impl Onion {
    pub(crate) fn new(key: route::Keys, now: Instant) -> Self {
        Self { now: Key::new(key, now), before: None }
    }

    /// This node on a path: its name and the key others wrap with.
    pub(crate) fn hop(&self) -> route::Hop {
        (*self.now.opens.name(), self.now.opens.public())
    }

    /// Whether the key is a day old or full. Forgets the one before once its time is over or it is full: it opens
    /// nothing more.
    pub(crate) fn old(&mut self, now: Instant) -> bool {
        self.before.take_if(|before| before.drawn + DAY + AFTER <= now || before.full());
        self.now.drawn + DAY <= now || self.now.full()
    }

    /// Takes `key`, drawn at `now`, as the one others wrap with from here on.
    pub(crate) fn turn(&mut self, key: route::Keys, now: Instant) {
        self.before = Some(std::mem::replace(&mut self.now, Key::new(key, now)));
    }

    /// Opens this node's layer of `packet` (`route::Keys::peel`) under either key, once.
    pub(crate) fn peel(
        &mut self,
        packet: &[u8],
        kind: route::Kind,
        randomness: &[u8; 32],
    ) -> Option<(route::Peeled, route::Back, u16)> {
        let first = *packet.first_chunk::<32>()?;
        let mut keys: Vec<&mut Key> = std::iter::once(&mut self.now).chain(&mut self.before).collect();
        if keys.iter().any(|key| key.known.contains(&first)) {
            return None;
        }
        // Remembered only once it opens, so junk pushes nothing out.
        let (at, peeled) =
            (0..).zip(&keys).find_map(|(at, key)| Some((at, key.opens.peel(packet, kind, randomness)?)))?;
        keys[at].opened(first).then_some(peeled)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use route::Kind::Packet;

    fn key(seed: u8) -> route::Keys {
        route::Keys::new([seed; 64], [7; 32])
    }

    fn packet(onion: &Onion, n: u8) -> Vec<u8> {
        route::wrap(&[onion.hop()], &[], &[n], Packet, || [n; 32]).unwrap().0
    }

    #[test]
    fn a_key_opens_packets_for_a_day_and_two_hours_and_none_twice() {
        let start = Instant::now();
        let (mut onion, hour) = (Onion::new(key(1), start), Duration::from_hours(1));
        let packets: Vec<_> = (1..5).map(|n| packet(&onion, n)).collect();
        let opens = |onion: &mut Onion, n: usize| onion.peel(&packets[n], Packet, &[9; 32]).is_some();
        assert!(opens(&mut onion, 0) && !opens(&mut onion, 0), "once, however much later");
        assert!(!onion.old(start + 23 * hour) && onion.old(start + 24 * hour));
        let day = start + 24 * hour;
        onion.turn(key(2), day);
        assert!(onion.hop().1 == key(2).public() && !onion.old(day + hour));
        assert!(opens(&mut onion, 1), "a wallet that read an older notice");
        assert!(!opens(&mut onion, 0) && !opens(&mut onion, 1), "remembered with its key");
        assert!(!onion.old(day + 2 * hour) && !opens(&mut onion, 2), "the key is gone");
        let new = packet(&onion, 5);
        assert!(onion.peel(&new, Packet, &[9; 32]).is_some());
        assert!(onion.peel(&[0; 8], Packet, &[9; 32]).is_none());
    }

    #[test]
    fn a_full_key_forgets_nothing_opens_nothing_more_and_is_turned() {
        let start = Instant::now();
        let mut onion = Onion::new(key(1), start);
        let recorded = packet(&onion, 1);
        assert!(onion.peel(&recorded, Packet, &[9; 32]).is_some());
        let first = |n: usize| {
            let mut first = [0xff; 32];
            first[..8].copy_from_slice(&n.to_le_bytes());
            first
        };
        assert!((1..OPENED).all(|n| onion.now.opened(first(n))) && onion.now.full());
        let later = start + Duration::from_hours(1);
        assert!(onion.peel(&recorded, Packet, &[9; 32]).is_none(), "the recorded packet is still refused");
        assert!(onion.peel(&packet(&onion, 2), Packet, &[9; 32]).is_none(), "and a new one under the full key");
        assert!(onion.old(later), "a turn is due");
        onion.turn(key(2), later);
        assert!(!onion.old(later) && onion.before.is_none(), "the full key is let go at once");
        assert!(onion.peel(&recorded, Packet, &[9; 32]).is_none(), "nothing opens it any more");
        assert!(onion.peel(&packet(&onion, 3), Packet, &[9; 32]).is_some());
    }
}
