//! A relay's proved wrong (spec: "What a relay can lose"; `design/relay-pool.md`, "Decided: the bond term of half a
//! year"): two notices its lasting key signed for the same time that say different things. Anyone who sees both can
//! put them in a block, and the relay's pay still held (`crate::pay_at`) goes back to the relays' pool, with no
//! share to whoever showed it, so framing a relay earns nothing. A failed check is never a proved wrong: it is a
//! checker's word.

use hash::{Digest, Tag, hash};
use keys::{T_KEY, T_SIGNATURE};
use tx::take;

/// Bytes of a relay's place in a notice: an IPv6 address, IPv4 mapped into it, and a port.
pub const PLACE: usize = 18;
/// Bytes of the key a relay's layers are wrapped for: an ML-KEM-1024 public key.
pub const ROUTE: usize = 1_568;
/// The most wrongs one block proves: each is about 15 kB.
pub const MOST: usize = 4;

/// What a relay's notice said and its signature over it, without the key (`peer::Notice`).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Said {
    /// The bond the notice names.
    pub bond: (Digest, u32),
    /// Where the relay said it takes connections.
    pub place: [u8; PLACE],
    /// Its hub's port.
    pub hub: u16,
    /// The key its layers are wrapped for.
    pub route: Box<[u8; ROUTE]>,
    /// When it said so, in seconds since 1970.
    pub time: u64,
    /// The lasting key's signature over [`signed`].
    pub signature: Box<[u8; T_SIGNATURE]>,
}

/// What a relay's lasting key signs in a notice: every field but the key and the signature, and the network.
#[must_use]
pub fn signed(bond: &(Digest, u32), place: &[u8; PLACE], hub: u16, route: &[u8; ROUTE], time: u64) -> Digest {
    let (index, hub, time) = (bond.1.to_le_bytes(), hub.to_le_bytes(), time.to_le_bytes());
    hash(Tag::Relay, &[tx::NETWORK, &bond.0, &index, place, &hub, route, &time])
}

impl Said {
    fn signed(&self) -> Digest {
        signed(&self.bond, &self.place, self.hub, &self.route, self.time)
    }

    fn encode(&self) -> Vec<u8> {
        let (index, hub, time) = (self.bond.1.to_le_bytes(), self.hub.to_le_bytes(), self.time.to_le_bytes());
        [&self.bond.0[..], &index, &self.place, &hub, &self.route[..], &time, &self.signature[..]].concat()
    }

    fn decode(b: &mut &[u8]) -> Option<Said> {
        let (tx, index) = (*take(b)?, u32::from_le_bytes(*take(b)?));
        let (place, hub, route) = (*take(b)?, u16::from_le_bytes(*take(b)?), Box::new(*take(b)?));
        let (time, signature) = (u64::from_le_bytes(*take(b)?), Box::new(*take(b)?));
        Some(Said { bond: (tx, index), place, hub, route, time, signature })
    }
}

/// Two notices of one lasting key for one time, and what the block takes back for them.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Wrong {
    /// The relay's lasting key: its name is the first half of this key's hash.
    pub key: Box<[u8; T_KEY]>,
    /// The two notices.
    pub said: [Said; 2],
    /// The relay's pay still held as the block comes, all of it, which goes back to the relays' pool: the block
    /// says it so that a wallet, which follows only its own coins, keeps the pool as nodes do (`state` checks it).
    pub taken: u64,
}

impl Wrong {
    /// The relay's name (`keys::node_name`).
    #[must_use]
    pub fn name(&self) -> [u8; 32] {
        keys::node_name(&self.key)
    }

    /// When the wrong was done, in seconds since 1970.
    #[must_use]
    pub fn time(&self) -> u64 {
        self.said[0].time
    }

    /// Whether it proves a wrong: both notices for one time, saying different things, each signed by the key.
    #[must_use]
    pub fn proved(&self) -> bool {
        let [a, b] = &self.said;
        let holds = |said: &Said| keys::notice_verify(&self.key, &said.signed(), &said.signature);
        a.time == b.time && a.signed() != b.signed() && holds(a) && holds(b)
    }

    /// Bytes on the wire.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let [a, b] = &self.said;
        [&self.key[..], &a.encode(), &b.encode(), &self.taken.to_le_bytes()].concat()
    }

    /// A wrong from its wire bytes, every byte used, or `None`. Whether it proves anything is [`Wrong::proved`].
    #[must_use]
    pub fn decode(mut b: &[u8]) -> Option<Wrong> {
        let b = &mut b;
        let key = Box::new(*take(b)?);
        let said = [Said::decode(b)?, Said::decode(b)?];
        let wrong = Wrong { key, said, taken: u64::from_le_bytes(*take(b)?) };
        b.is_empty().then_some(wrong)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn two_notices_for_one_time_that_differ_prove_a_wrong_and_nothing_else_does() {
        let relay = keys::Identity::new([3; 32]);
        let said = |hub: u16, time: u64| {
            let mut said = Said {
                bond: ([1; 64], 0),
                place: [2; PLACE],
                hub,
                route: Box::new([4; ROUTE]),
                time,
                signature: Box::new([0; T_SIGNATURE]),
            };
            said.signature = Box::new(relay.notice(&said.signed(), [5; 32]));
            said
        };
        let wrong = |a, b| Wrong { key: Box::new(*relay.key()), said: [a, b], taken: 7 };
        let proved = wrong(said(1, 100), said(2, 100));
        assert!(proved.proved());
        assert_eq!(Wrong::decode(&proved.encode()), Some(proved.clone()));
        assert_eq!(proved.name(), keys::node_name(relay.key()));
        assert!(!wrong(said(1, 100), said(2, 101)).proved(), "two times: the later stands, no wrong");
        assert!(!wrong(said(1, 100), said(1, 100)).proved(), "one notice twice");
        let mut forged = proved.clone();
        forged.said[1].hub = 3;
        assert!(!forged.proved(), "a notice changed after signing");
        let other = keys::Identity::new([6; 32]);
        assert!(!Wrong { key: Box::new(*other.key()), ..proved }.proved(), "another key");
    }
}
