//! A relay's proved wrong (spec: "What a relay can lose"), one of two: two notices its lasting key signed for the same
//! time that say different things, or two votes no honest relay gives both. Anyone who sees the two can put them in a
//! block. For notices the relay's pay still held goes back to the relays' pool, for votes a part of its bond
//! (`crate::bonds`), with no share to whoever showed it, so framing a relay earns nothing. A failed check is never a
//! proved wrong: it is a checker's word.

use finality::Message;
use hash::{Digest, Tag, hash};
use keys::{T_KEY, T_SIGNATURE};
use tx::{Entry, take};

/// Bytes of a relay's place in a notice: an IPv6 address, IPv4 mapped into it, and a port.
pub const PLACE: usize = 18;
/// Bytes of the key a relay's layers are wrapped for: an ML-KEM-1024 public key.
pub const ROUTE: usize = 1_568;
/// The most wrongs one block proves: each is about 15 kB.
pub const MOST: usize = 4;
/// The kinds of wrong its first byte says: two notices, or two votes.
const NOTICES: u8 = 0;
const VOTES: u8 = 1;

/// What a relay's notice said and its signature over it, without the key (`peer::Notice`).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Said {
    /// The bond the notice names.
    pub bond: Entry,
    /// Where the relay said it takes connections.
    pub place: [u8; PLACE],
    /// The key its layers are wrapped for.
    pub route: Box<[u8; ROUTE]>,
    /// When it said so, in seconds since 1970.
    pub time: u64,
    /// The lasting key's signature over [`signed`].
    pub signature: Box<[u8; T_SIGNATURE]>,
}

/// What a relay's lasting key signs in a notice: every field but the key and the signature, and the network.
#[must_use]
pub fn signed(bond: &Entry, place: &[u8; PLACE], route: &[u8; ROUTE], time: u64) -> Digest {
    hash(Tag::Relay, &[tx::NETWORK, bond, place, route, &time.to_le_bytes()])
}

impl Said {
    fn signed(&self) -> Digest {
        signed(&self.bond, &self.place, &self.route, self.time)
    }

    fn encode(&self) -> Vec<u8> {
        [&self.bond[..], &self.place, &self.route[..], &self.time.to_le_bytes(), &self.signature[..]].concat()
    }

    fn decode(b: &mut &[u8]) -> Option<Said> {
        let (bond, place, route) = (*take(b)?, *take(b)?, Box::new(*take(b)?));
        let (time, signature) = (u64::from_le_bytes(*take(b)?), Box::new(*take(b)?));
        Some(Said { bond, place, route, time, signature })
    }
}

/// What a relay's lasting key signs as it votes on the block that is final next after the block `after`, a height and
/// an ID: that block, what it says, and the network.
#[must_use]
pub fn voted((height, id): &(u64, Digest), message: Message) -> Digest {
    hash(Tag::Vote, &[tx::NETWORK, &height.to_le_bytes(), id, &message.encode()])
}

/// Two votes of one relay on the same decision.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Votes {
    /// The last final block as both were given, which names the decision: its height and ID.
    pub after: (u64, Digest),
    /// What the relay said, and its lasting key's signature over [`voted`].
    pub said: [(Message, Box<[u8; T_SIGNATURE]>); 2],
}

/// The two things a relay signed that no honest relay signs both.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Proof {
    /// Two notices for one time.
    Notices([Said; 2]),
    /// Two votes.
    Votes(Votes),
}

/// A relay's wrong, with its proof.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Wrong {
    /// The relay's lasting key: its name is the first half of this key's hash.
    pub key: Box<[u8; T_KEY]>,
    /// The proof.
    pub proof: Proof,
}

impl Wrong {
    /// The relay's name (`keys::node_name`).
    #[must_use]
    pub fn name(&self) -> [u8; 32] {
        keys::node_name(&self.key)
    }

    /// The time of its two notices, in seconds since 1970, if they are its proof.
    #[must_use]
    pub fn time(&self) -> Option<u64> {
        match &self.proof {
            Proof::Notices([said, _]) => Some(said.time),
            Proof::Votes(_) => None,
        }
    }

    /// Whether it proves a wrong: both notices for one time, saying different things, or votes against each other
    /// (`finality::Message::against`), each signed by the key.
    #[must_use]
    pub fn proved(&self) -> bool {
        match &self.proof {
            Proof::Notices([a, b]) => {
                let holds = |said: &Said| keys::notice_verify(&self.key, &said.signed(), &said.signature);
                a.time == b.time && a.signed() != b.signed() && holds(a) && holds(b)
            }
            Proof::Votes(Votes { after, said: [a, b] }) => {
                let holds = |(message, signature): &(Message, Box<[u8; T_SIGNATURE]>)| {
                    keys::vote_verify(&self.key, &voted(after, *message), signature)
                };
                a.0.against(b.0) && holds(a) && holds(b)
            }
        }
    }

    /// Bytes on the wire.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let (kind, proof) = match &self.proof {
            Proof::Notices(said) => (NOTICES, said.iter().flat_map(Said::encode).collect()),
            Proof::Votes(Votes { after: (height, id), said }) => {
                let said =
                    said.iter().flat_map(|(message, signature)| [&message.encode()[..], &signature[..]].concat());
                (VOTES, height.to_le_bytes().into_iter().chain(*id).chain(said).collect::<Vec<u8>>())
            }
        };
        [&[kind], &self.key[..], &proof].concat()
    }

    /// A wrong from its wire bytes, every byte used, or `None`. Whether it proves anything is [`Wrong::proved`].
    #[must_use]
    pub fn decode(mut b: &[u8]) -> Option<Wrong> {
        let b = &mut b;
        let ([kind], key) = (*take(b)?, Box::new(*take(b)?));
        let proof = match kind {
            NOTICES => Proof::Notices([Said::decode(b)?, Said::decode(b)?]),
            VOTES => {
                let after = (u64::from_le_bytes(*take(b)?), *take(b)?);
                let mut said = || Some((Message::decode(b)?, Box::new(*take(b)?)));
                Proof::Votes(Votes { after, said: [said()?, said()?] })
            }
            _ => return None,
        };
        b.is_empty().then_some(Wrong { key, proof })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use finality::Said::{First, Proposal, Second};

    #[test]
    fn two_notices_for_one_time_that_differ_prove_a_wrong_and_nothing_else_does() {
        let relay = keys::Identity::new([3; 32]);
        let said = |route: u8, time: u64| {
            let mut said = Said {
                bond: [1; 64],
                place: [2; PLACE],
                route: Box::new([route; ROUTE]),
                time,
                signature: Box::new([0; T_SIGNATURE]),
            };
            said.signature = Box::new(relay.notice(&said.signed(), [5; 32]));
            said
        };
        let wrong = |a, b| Wrong { key: Box::new(*relay.key()), proof: Proof::Notices([a, b]) };
        let proved = wrong(said(1, 100), said(2, 100));
        assert!(proved.proved());
        assert_eq!(Wrong::decode(&proved.encode()), Some(proved.clone()));
        assert!(Wrong::decode(&[&[2], &proved.encode()[1..]].concat()).is_none(), "a kind no rule knows");
        assert_eq!((proved.name(), proved.time()), (keys::node_name(relay.key()), Some(100)));
        assert!(!wrong(said(1, 100), said(2, 101)).proved(), "two times: the later stands, no wrong");
        assert!(!wrong(said(1, 100), said(1, 100)).proved(), "one notice twice");
        let mut forged = said(2, 100);
        *forged.route = [3; ROUTE];
        assert!(!wrong(said(1, 100), forged).proved(), "a notice changed after signing");
        let other = keys::Identity::new([6; 32]);
        assert!(!Wrong { key: Box::new(*other.key()), ..proved }.proved(), "another key");
    }

    #[test]
    fn two_votes_against_each_other_prove_a_wrong_and_nothing_else_does() {
        let relay = keys::Identity::new([3; 32]);
        let (a, b, after) = ([1; 64], [2; 64], (40, [9; 64]));
        let vote = |after: &(u64, Digest), round, said| {
            let message = Message { round, said };
            (message, Box::new(relay.vote(&voted(after, message), [5; 32])))
        };
        let wrong = |one, other| Wrong {
            key: Box::new(*relay.key()),
            proof: Proof::Votes(Votes { after, said: [one, other] }),
        };
        let of = |round, said| vote(&after, round, said);
        let twice = wrong(of(3, First(Some(a), None)), of(3, First(Some(b), None)));
        let freed = wrong(of(3, Second(Some(a))), of(5, First(Some(b), Some(2))));
        for proved in [&twice, &freed, &wrong(of(5, First(Some(b), Some(2))), of(3, Second(Some(a))))] {
            assert!(proved.proved());
            let bytes = proved.encode();
            assert_eq!(Wrong::decode(&bytes).as_ref(), Some(proved));
            assert!(Wrong::decode(&bytes[..bytes.len() - 1]).is_none());
            assert!(Wrong::decode(&[&bytes[..], &[0]].concat()).is_none() && proved.time().is_none());
            assert!(Wrong::decode(&[&[NOTICES], &bytes[1..]].concat()).is_none(), "no two notices");
        }
        assert!(wrong(of(1, Proposal(a, None)), of(1, Proposal(b, None))).proved(), "two proposals");
        assert!(!wrong(of(3, Second(Some(a))), of(5, First(Some(b), Some(3)))).proved(), "it named a round since");
        assert!(!wrong(of(3, First(Some(a), None)), of(3, First(Some(a), None))).proved(), "one vote twice");
        for other in [(41, [9; 64]), (40, [8; 64])] {
            let elsewhere = vote(&other, 3, First(Some(b), None));
            assert!(!wrong(of(3, First(Some(a), None)), elsewhere).proved(), "another decision's vote");
        }
        let mut changed = of(3, First(Some(a), None));
        changed.0.said = First(Some([7; 64]), None);
        assert!(!wrong(changed, of(3, First(Some(b), None))).proved(), "a vote changed after signing");
        let mut signed = of(3, First(Some(a), None));
        *signed.1 = relay.notice(&voted(&after, signed.0), [5; 32]);
        assert!(!wrong(signed, of(3, First(Some(b), None))).proved(), "signed as a notice");
        let other = keys::Identity::new([6; 32]);
        assert!(!Wrong { key: Box::new(*other.key()), ..twice }.proved(), "another key");
    }
}
