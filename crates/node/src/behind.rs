//! A node that was away for longer than its peers keep the proofs of final blocks, once relays make the blocks (spec:
//! "Final blocks", "Relays make the blocks").
//!
//! It goes from its last final block to the network's by one newer proof. If more than two thirds of the coins of its
//! own decision signed that, the block the proof's decision comes after is final, as with [`Voting::skips`]: an honest
//! one is among them, and none votes in a decision before it has seen that. Each header names the final block before
//! it, so the headers are read from there back to a block that is here, and then the blocks from here on, each checked
//! whole.
//!
//! So nothing on the way rests on who brings it, and what a peer can do is be slow. A header is taken from any peer,
//! but only the one that is asked goes on being asked, and only while it brings all it can: one that brings fewer, or
//! others among them, is not asked again before the others, nor is one that says nothing for [`STUCK`]. The next blocks
//! are named to [`Making`], which asks for each of every peer in turn. If nothing came while every peer had its time,
//! the way is given up and the proof after this node's last final block asked for: a newer one begins another.
//!
//! [`Making`]: crate::made::Making
//!
//! [`Voting::skips`]: crate::votes::Voting::skips

use crate::finals::BACK;
use crate::votes::{Chain, PROOFS};
use crate::{Node, lock};
use chain::Header;
use forks::{Finished, Forks};
use hash::Digest;
use peer::{BATCH, Final, Message};
use std::net::SocketAddr;
use std::time::{Duration, Instant};
use tx::Proved;

/// How many decisions behind a node reads headers back. While it is less, the proofs it lacks are asked for one by one.
const FAR: u64 = if cfg!(test) { 4 } else { PROOFS as u64 / 2 };
/// Blocks asked for at once.
const AT_ONCE: usize = 8;
/// How long a peer has for the headers it was asked for.
const STUCK: Duration = Duration::from_secs(if cfg!(test) { 1 } else { 30 });

/// The way from this node's last final block to that of a proof.
pub(crate) struct Behind {
    proof: Final,
    /// The final blocks between, the newest first, and the one before the last of them if its header is to come.
    way: Vec<Digest>,
    next: Option<Digest>,
    /// The peer that is asked for headers, for those from which on, and since when.
    from: SocketAddr,
    asked: (Digest, Instant),
    /// When it came further last: by all the headers one message holds, or by a block.
    moved: Instant,
}

impl Behind {
    /// The blocks to make final next, the oldest first, once every header is here.
    pub fn oldest(&self) -> Vec<Digest> {
        let here = self.way.iter().rev().filter(|_| self.next.is_none());
        here.take(AT_ONCE).copied().collect()
    }

    /// The first is final.
    fn goes_on(&mut self) {
        self.way.pop();
        self.moved = Instant::now();
    }

    /// Takes those of the `headers` that the peer at `at` brings which are the next of the way, up to a block that is
    /// `here`. Returns whether it brought all it could: as many as one message holds, each of the way, from the one it
    /// was asked for or all of them new, or the last there are. Another may have brought some of them since it was
    /// asked.
    fn takes(&mut self, at: SocketAddr, headers: &[Header], here: impl Fn(&Digest) -> bool) -> bool {
        let (had, ids) = (self.way.len(), headers.iter().map(Header::id).collect::<Vec<_>>());
        let first = ids.iter().position(|id| self.next == Some(*id)).unwrap_or(ids.len());
        for (id, h) in ids.iter().zip(headers).skip(first) {
            if self.next != Some(*id) {
                break;
            }
            self.way.push(*id);
            self.next = Some(turns::before(h));
        }
        let start = self.way.iter().position(|id| *id == self.asked.0).filter(|_| at == self.from);
        let asked = start.is_some_and(|start| self.way[start..].starts_with(&ids));
        let all = ids.len() == BATCH && (asked || self.way.len() - had == BATCH);
        // A block of this node's active chain ends the way: what lies under it is here.
        if let Some(met) = self.way.iter().chain(&self.next).skip(had).position(here) {
            self.way.extend(self.next.take());
            self.way.truncate(had + met + 1);
        }
        all || self.next.is_none() && self.way.len() > had
    }

    /// Asks the peer at `to` for the next headers.
    fn asks(&mut self, to: SocketAddr) -> Option<(SocketAddr, Message)> {
        let next = self.next?;
        (self.from, self.asked) = (to, (next, Instant::now()));
        Some((to, Message::GetRan(next)))
    }

    /// Asks the one of `peers` after the last for the next headers.
    fn turns(&mut self, peers: &[SocketAddr]) -> Option<(SocketAddr, Message)> {
        let at = peers.iter().position(|peer| *peer == self.from).map_or(0, |at| at + 1);
        self.asks(peers.get(at % peers.len().max(1)).copied().unwrap_or(self.from))
    }
}

/// Whether `proof` shows that the block its decision comes after is final, to a node whose own decision has the relays
/// `list`: more than two thirds of their coins signed it.
fn shows(proof: &Final, list: &[([u8; 32], u64)], chain: &impl Chain) -> bool {
    let listed = |relay: &[u8; 32]| list.iter().any(|(name, _)| name == relay);
    let known = proof.votes.iter().filter(|(relay, _)| listed(relay));
    let known: Vec<_> = known.filter_map(|vote| Some((chain.key(&vote.0)?, vote))).collect();
    let votes = known.iter().map(|(_, vote)| (*vote).clone()).collect();
    let (enough, signed) = (Final { votes, ..proof.clone() }.enough(list), proof.signed());
    enough && known.iter().all(|(key, (_, signature))| keys::vote_verify(key, &signed, signature))
}

impl<W: Fn(&[u8; 32], &[u8]) -> [u8; 32] + Sync, P: Fn(Proved<'_>) -> bool + Sync> Node<W, P> {
    /// What to ask the peer at `from` after a `proof` of a decision later than this node's own: for the proof of that,
    /// or if this node is far behind for the headers back from the block this one shows to be final. Nothing while it
    /// is on such a way, nor once one led to a block it does not take by itself ([`Node::keeps`]).
    pub(crate) fn falls_behind(
        &self,
        forks: &Forks,
        proof: &Final,
        from: SocketAddr,
        chain: &impl Chain,
    ) -> Option<Message> {
        let last = forks.last()?;
        let mut making = lock(&self.making);
        if making.behind.is_some() || self.holds_back(forks) {
            return None;
        }
        let far = proof.after.0 >= last.at.0 + FAR && forks.state().course().is_some();
        // `shows` asks `chain` for keys alone. `known` and `fresh` take `making` themselves, which is held here: asked
        // for them, the node would stop.
        if !far || !shows(proof, &last.voters, chain) {
            return Some(Message::GetFinal(last.at.1));
        }
        let (next, now) = (proof.after.1, Instant::now());
        let (proof, asked) = (proof.clone(), (next, now));
        making.behind = Some(Behind { proof, way: vec![], next: Some(next), from, asked, moved: now });
        Some(Message::GetRan(next))
    }

    /// Takes the headers of the way that the peer at `at` brings, each of which names the next.
    pub(crate) fn ran(&self, at: SocketAddr, headers: &[Header]) {
        let peers = self.voters();
        let forks = self.chain();
        let mut making = lock(&self.making);
        let Some(behind) = &mut making.behind else { return };
        let here = |id: &Digest| forks.number(id).and_then(|at| forks.at(usize::try_from(at).ok()?)) == Some(*id);
        let full = behind.takes(at, headers, here);
        if full {
            behind.moved = Instant::now();
        }
        // Headers nobody asked it for give a peer no turn: it could take that of one that answers, and then say
        // nothing.
        let asks = if at == behind.from && full {
            behind.asks(at)
        } else if at == behind.from {
            behind.turns(&peers)
        } else {
            None
        };
        drop((making, forks));
        if let Some((to, ask)) = asks {
            self.send(|peer| *peer == to, &ask.encode());
        }
        self.catches_up();
    }

    /// Makes final what has come of the way, asks for more of it, and once it is gone takes the proof it led to.
    pub(crate) fn catches_up(&self) {
        if lock(&self.making).behind.is_none() {
            return;
        }
        let (mut forks, mut votes) = (self.chain(), lock(&self.votes));
        loop {
            let oldest = lock(&self.making).behind.as_ref().map_or_else(Vec::new, Behind::oldest);
            let Some(&id) = oldest.first() else { break };
            if !forks.is_final(&id) {
                match forks.finish(&id, &[], BACK, self.now(), |asked| self.proven(asked)) {
                    Ok(Finished::Final(_)) => self.settled(&forks),
                    Ok(Finished::Not) => break,
                    how => {
                        self.keeps(&forks, &id, &how);
                        lock(&self.making).behind = None;
                        return;
                    }
                }
            }
            if let Some(behind) = &mut lock(&self.making).behind {
                behind.goes_on();
            }
        }
        // The votes kept for a decision that is over are of no use.
        drop(self.named(&mut forks, &mut votes));
        let wanted = forks.wanted();
        drop((forks, votes));
        let done = lock(&self.making).behind.take_if(|behind| behind.way.is_empty() && behind.next.is_none());
        if let Some(Behind { proof, from, .. }) = done {
            let _ = self.proves(&proof, from);
            return self.wants(from);
        }
        let peers = self.voters();
        let mut making = lock(&self.making);
        let Some(behind) = &mut making.behind else { return };
        let (from, time) = (behind.from, STUCK * u32::try_from(peers.len() + 2).unwrap_or(u32::MAX));
        if behind.moved.elapsed() >= time {
            making.behind = None;
            making.proves(None, None);
            drop(making);
            let after = lock(&self.votes).after().1;
            return self.says(None, &Message::GetFinal(after));
        }
        let asks = if behind.asked.1.elapsed() >= STUCK { behind.turns(&peers) } else { None };
        making.proves(wanted, Some(from));
        drop(making);
        if let Some((to, ask)) = asks {
            self.send(|peer| *peer == to, &ask.encode());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::made::blank;

    #[test]
    fn a_peer_is_asked_on_while_it_brings_all_it_was_asked_for_whoever_brought_some_of_it_before() {
        let mut way: Vec<Header> = vec![];
        for n in 0..3 * BATCH as u64 {
            let mut header = blank(n, [0; 64]).header;
            header.prev = way.last().map_or([0; 64], Header::id);
            way.push(header);
        }
        way.reverse();
        let [one, other] = [1, 2].map(|port| SocketAddr::from(([127, 0, 0, 1], port)));
        let (first, now) = (way[0].id(), Instant::now());
        let proof = Final { after: (0, first), block: [0; 64], round: 0, votes: vec![] };
        let (next, asked) = (Some(first), (first, now));
        let mut behind = Behind { proof, way: vec![], next, from: one, asked, moved: now };
        let takes = |behind: &mut Behind, at, headers: &[Header]| behind.takes(at, headers, |id| *id == [0; 64]);

        assert!(!takes(&mut behind, other, &way[..500]));
        assert!(takes(&mut behind, one, &way[..BATCH]), "all it was asked for, though it began with known ones");
        behind.asks(one).unwrap();
        // One that is new is no more than one, be it after those that are here or after others.
        assert!(!takes(&mut behind, one, &way[1..=BATCH]) && behind.way.len() == BATCH + 1);
        let mut junk = vec![blank(9, [9; 64]).header; BATCH - 1];
        junk.push(way[BATCH + 1].clone());
        assert!(!takes(&mut behind, one, &junk) && behind.way.len() == BATCH + 2);
        assert!(!takes(&mut behind, other, &way[BATCH + 1..=2 * BATCH]));
        assert!(takes(&mut behind, one, &way[BATCH..2 * BATCH]), "though another brought every one of them since");
        behind.asks(one).unwrap();
        assert!(!takes(&mut behind, one, &way[BATCH..2 * BATCH]), "nothing it was asked for now");
        assert!(takes(&mut behind, other, &way[2 * BATCH + 1..]), "the last there are");
        assert!(behind.next.is_none() && behind.way.len() == 3 * BATCH + 1);
    }
}
