//! A relay's vote on blocks (spec: "Network", the relays' vote): a link from one block to a later one, as in Casper
//! FFG. Nodes count the votes; no block is refused or kept for one.

use crate::{AM_SIGNATURE, most};
use hash::Digest;

/// A block as a vote names it: its height and its ID.
pub type Named = (u64, Digest);

/// Bytes of a vote.
pub const VOTE: usize = 32 + 2 * (8 + 64) + AM_SIGNATURE;

/// A relay's word that `source` has its two thirds and that it votes `target` after it. It names no key: who reads
/// it has the relay's from its notice.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Vote {
    /// The relay's name.
    pub relay: [u8; 32],
    /// The newest block of its chain that votes of more than two thirds of the coins bonded link to.
    pub source: Named,
    /// The block it votes for: a later one of the same chain.
    pub target: Named,
    /// The relay's lasting key's signature over [`Vote::signed`].
    pub signature: Box<[u8; AM_SIGNATURE]>,
}

impl Vote {
    /// What the lasting key signs: the two blocks, and the network.
    #[must_use]
    pub fn signed(&self) -> Digest {
        hash::hash(hash::Tag::Vote, &[tx::NETWORK, &named(&self.source), &named(&self.target)])
    }

    /// Whether no honest relay signs both: they are one relay's, and name two blocks at one target height, or one
    /// link lies inside the other. Either pair is the proof, with nothing else to read.
    #[must_use]
    pub fn wrongs(&self, other: &Vote) -> bool {
        let inside = |a: &Vote, b: &Vote| a.source.0 < b.source.0 && b.target.0 < a.target.0;
        let twice = self.target.0 == other.target.0 && (self.source, self.target) != (other.source, other.target);
        self.relay == other.relay && (twice || inside(self, other) || inside(other, self))
    }

    /// The vote as it goes between nodes and into the file of the relay that made it.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        [&self.relay[..], &named(&self.source), &named(&self.target), &self.signature[..]].concat()
    }

    /// The vote these bytes are, if they are one whose target is above its source.
    #[must_use]
    pub fn decode(mut b: &[u8]) -> Option<Vote> {
        let b = &mut b;
        let block = |b: &mut &[u8]| Some((u64::from_le_bytes(*tx::take(b)?), *tx::take(b)?));
        let (relay, source, target) = (*tx::take(b)?, block(b)?, block(b)?);
        let vote = Vote { relay, source, target, signature: Box::new(*tx::take(b)?) };
        (b.is_empty() && source.0 < target.0).then_some(vote)
    }
}

/// Whether the votes `by` link `source` to `target`: the relays of those that name both hold more than two thirds
/// of the coins `bonded`, each relay with what it counts (`State::bonded`).
#[must_use]
pub fn linked(by: &[Vote], source: &Named, target: &Named, bonded: &[([u8; 32], u64)]) -> bool {
    let votes = |name: &[u8; 32]| by.iter().any(|v| v.relay == *name && v.source == *source && v.target == *target);
    most(votes, bonded)
}

fn named((height, id): &Named) -> Vec<u8> {
    [&height.to_le_bytes()[..], id].concat()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vote(relay: u8, source: (u64, u8), target: (u64, u8)) -> Vote {
        let block = |(height, id): (u64, u8)| (height, [id; 64]);
        Vote {
            relay: [relay; 32],
            source: block(source),
            target: block(target),
            signature: Box::new([0; AM_SIGNATURE]),
        }
    }

    #[test]
    fn two_votes_wrong_each_other_at_one_height_or_one_inside_the_other() {
        let first = vote(1, (2, 2), (5, 5));
        assert!(first.wrongs(&vote(1, (2, 2), (5, 6))), "two blocks at one height");
        assert!(first.wrongs(&vote(1, (3, 3), (5, 5))), "one target from two sources");
        assert!(first.wrongs(&vote(1, (3, 3), (4, 4))) && vote(1, (3, 3), (4, 4)).wrongs(&first), "one inside");
        assert!(!first.wrongs(&vote(1, (2, 2), (6, 6))) && !first.wrongs(&vote(1, (5, 5), (6, 6))), "one after");
        assert!(!first.wrongs(&vote(1, (1, 1), (4, 4))), "links that cross, neither inside");
        assert!(!first.wrongs(&vote(2, (2, 2), (5, 6))), "another relay's");
        let again = Vote { signature: Box::new([9; AM_SIGNATURE]), ..first.clone() };
        assert!(!first.wrongs(&again), "the same vote signed again");
    }

    #[test]
    fn a_link_holds_by_more_than_two_thirds_of_the_coins_bonded() {
        let (source, target) = ((2, [2; 64]), (5, [5; 64]));
        let by = |relays: &[u8]| relays.iter().map(|relay| vote(*relay, (2, 2), (5, 5))).collect::<Vec<_>>();
        let even = [1, 2, 3, 4].map(|relay| ([relay; 32], 10));
        assert!(linked(&by(&[1, 2, 3]), &source, &target, &even));
        assert!(!linked(&by(&[1, 2]), &source, &target, &even[..3]), "two thirds and no more");
        let uneven = [([1; 32], 90), ([2; 32], 10), ([3; 32], 10)];
        assert!(linked(&by(&[1]), &source, &target, &uneven), "by coins, not by relays");
        assert!(!linked(&by(&[2, 3, 9]), &source, &target, &uneven), "one not registered counts nothing");
        let mut split = by(&[1, 2]);
        split.extend([vote(3, (2, 2), (5, 6)), vote(4, (1, 1), (5, 5))]);
        assert!(!linked(&split, &source, &target, &even), "another target and another source are other links");
        assert!(!linked(&[], &source, &target, &[]), "none registered");
    }

    #[test]
    fn a_vote_crosses_whole_and_is_signed_as_a_vote_alone() {
        let relay = keys::Identity::new([4; 32]);
        let mut made = vote(1, (2, 2), (5, 5));
        *made.signature = relay.vote(&made.signed(), [1; 32]);
        let bytes = made.encode();
        assert_eq!((bytes.len(), Vote::decode(&bytes)), (VOTE, Some(made.clone())));
        assert!(Vote::decode(&bytes[..VOTE - 1]).is_none() && Vote::decode(&[&bytes[..], &[0]].concat()).is_none());
        assert!(Vote::decode(&vote(1, (5, 5), (5, 6)).encode()).is_none(), "a target not above its source");
        assert!(keys::vote_verify(relay.key(), &made.signed(), &made.signature));
        assert!(!keys::lock_verify(relay.key(), &made.signed(), &made.signature), "no relay's word on a payment");
        for other in [vote(1, (2, 3), (5, 5)), vote(1, (2, 2), (5, 6)), vote(1, (2, 2), (6, 5))] {
            assert!(!keys::vote_verify(relay.key(), &other.signed(), &made.signature), "every field is signed");
        }
    }
}
