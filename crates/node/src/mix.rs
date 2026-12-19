//! The packets a relay holds before it hands them on (`docs/network.md`, section 4): a private payment waits at each
//! relay of its path for as long as its sender drew, among the others held, so whoever watches the relay's links cannot
//! tell which of the packets that came is the one that leaves.
//!
//! What is held is bounded, in all and for each who hands packets over, and past a bound a new packet is refused: one
//! let go early to make room would be let go by whoever fills the relay, and leave alone.

use crate::group;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

/// The most packets held at once, the largest of them a mebibyte. Provisional.
const MOST: usize = 512;
/// The most from all clients together, and from one relay.
const PART: usize = MOST / 4;
/// The most from one client's address, and from the clients of one part of the network.
const EACH: usize = 8;
const GROUP: usize = PART / 8;

/// What a relay holds, each with who handed it over, whether that is a client, and when it is due.
pub(crate) struct Mix<T>(Vec<(Instant, SocketAddr, bool, T)>);

impl<T> Default for Mix<T> {
    fn default() -> Self {
        Self(vec![])
    }
}

impl<T> Mix<T> {
    /// Holds `what`, handed over by the `client` or relay at `from`, until `due`. Says whether there was room.
    pub(crate) fn hold(&mut self, due: Instant, from: SocketAddr, client: bool, what: T) -> bool {
        let count = |of: &dyn Fn(&SocketAddr) -> bool| {
            self.0.iter().filter(|(_, at, theirs, _)| *theirs == client && of(at)).count()
        };
        let room = self.0.len() < MOST
            && if client {
                count(&|_| true) < PART
                    && count(&|at| at.ip() == from.ip()) < EACH
                    && count(&|at| group(at) == group(&from)) < GROUP
            } else {
                count(&|at| *at == from) < PART
            };
        if room {
            self.0.push((due, from, client, what));
        }
        room
    }

    /// Takes out what is due at `now`, the first due first, each with who handed it over.
    pub(crate) fn due(&mut self, now: Instant) -> Vec<(SocketAddr, T)> {
        let mut due: Vec<_> = self.0.extract_if(.., |(at, ..)| *at <= now).collect();
        due.sort_by_key(|(at, ..)| *at);
        due.into_iter().map(|(_, from, _, what)| (from, what)).collect()
    }
}

/// A packet or a payment a relay holds.
pub(crate) enum Held {
    /// For the relay of this name, tried while its link is down until the time beside it.
    Next(route::Name, Vec<u8>, Instant),
    /// A path's last message.
    Last(Vec<u8>),
}

#[cfg(feature = "privacy-tests")]
impl Held {
    /// What tells it from the others in the privacy tests' trace: bytes of the packet inside, random to all.
    pub(crate) fn mark(&self) -> u64 {
        let (Held::Next(_, bytes, _) | Held::Last(bytes)) = self;
        bytes.last_chunk().map_or(0, |last| u64::from_le_bytes(*last))
    }
}

/// How long a packet whose next relay has no link here is tried again, and how often.
pub(crate) const TRIED: Duration = Duration::from_secs(120);
pub(crate) const AGAIN: Duration = Duration::from_secs(5);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_is_held_leaves_by_its_time_and_not_by_when_it_came() {
        let (mut mix, now) = (Mix::default(), Instant::now());
        let at = |port: u16| SocketAddr::from(([10, 0, 0, 1], port));
        for (secs, what) in [(30, 'a'), (10, 'b'), (20, 'c')] {
            assert!(mix.hold(now + Duration::from_secs(secs), at(1), false, what));
        }
        assert_eq!(mix.due(now + Duration::from_secs(9)), [] as [(SocketAddr, char); 0]);
        assert_eq!(mix.due(now + Duration::from_secs(20)), [(at(1), 'b'), (at(1), 'c')]);
        assert_eq!(mix.due(now + Duration::from_secs(60)), [(at(1), 'a')]);
    }

    #[test]
    fn no_one_fills_a_relay_alone_and_none_held_is_lost_to_a_flood() {
        let (mut mix, now) = (Mix::default(), Instant::now());
        let at = |a: u16, b: u8, port: u16| {
            let [high, low] = a.to_be_bytes();
            SocketAddr::from(([high, low, 0, b], port))
        };
        let mut held = |from, client| (0..MOST).take_while(|_| mix.hold(now, from, client, ())).count();
        // A client's address, whatever ports it comes from, and a part of the network: an eighth of the clients' part.
        assert_eq!((held(at(1, 1, 1), true), held(at(1, 1, 2), true)), (EACH, 0));
        assert_eq!((held(at(1, 2, 1), true), held(at(1, 3, 1), true)), (GROUP - EACH, 0));
        // All clients: a quarter. Relays still have theirs, a quarter each, and then the relay is full.
        assert_eq!((2..100).map(|a| held(at(a, 1, 1), true)).sum::<usize>(), PART - GROUP);
        assert_eq!([1, 2, 3, 4].map(|port| held(at(1, 1, port), false)), [PART, PART, PART, 0]);
        // Nothing held was let go for what was refused.
        assert_eq!(mix.due(now).len(), MOST);
    }
}
