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
//! Most peers have the proofs of a block's payments for `turns::KEPT` seconds and little more. A block made while
//! this node was away, and older than that when it came back ([`Away`]), it takes without them, on the votes' word. Of
//! any other it asks on until a peer gives them: else who has two thirds of the coins could make false ones, keep the
//! proofs back, and have the nodes that were there take them later.
//!
//! The block its release names is another such way, on which no proof is asked for: a node that was away for longer
//! than the relays' word holds, or a new one, goes to it and then on by votes.
//!
//! [`Making`]: crate::made::Making
//!
//! [`Voting::skips`]: crate::votes::Voting::skips

use crate::finals::BACK;
use crate::votes::{Chain, PROOFS, Proved as Shown};
use crate::{Node, hex, lock};
use chain::Header;
use forks::{Finished, Forks};
use hash::Digest;
use peer::{BATCH, Final, Message};
use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{self, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering::Relaxed;
use std::time::{Duration, Instant};
use turns::{KEPT, PLACE};
use tx::Proved;

/// How many decisions behind a node reads headers back. While it is less, the proofs it lacks are asked for one by one.
const FAR: u64 = if cfg!(test) { 4 } else { PROOFS as u64 / 2 };
/// Blocks asked for at once.
const AT_ONCE: usize = 8;
/// How long a peer has for the headers it was asked for.
const STUCK: Duration = Duration::from_secs(if cfg!(test) { 1 } else { 30 });

/// The most times away that are remembered. A block of an earlier one is asked for with its proofs.
const TIMES: usize = 8;

/// When this node had no peer, by its clock: the file `away` of its directory, a number a line.
pub(crate) struct Away {
    file: PathBuf,
    /// When it last had one. None if that is not known: the time up to now then counts as if it had.
    there: Option<u64>,
    /// The times of more than [`KEPT`] seconds without one that its chain is not past yet, each from when to when.
    times: Vec<(u64, u64)>,
    /// Whether the last write failed: that is said once.
    unwritten: bool,
    /// Whether an old file is still there that could neither be written nor deleted: no block is taken for missed then.
    stale: bool,
}

impl Away {
    /// What the node in `dir` knows of it, `new` being whether it has no final block yet: it then was away until now.
    pub fn open(dir: &Path, new: bool) -> Away {
        let file = dir.join("away");
        let text = fs::read_to_string(&file).unwrap_or_default();
        let numbers: Option<Vec<u64>> = text.lines().map(|line| line.parse().ok()).collect();
        let numbers = numbers.unwrap_or_default();
        let (there, times) = match numbers.split_first() {
            Some((there, times)) if times.len().is_multiple_of(2) => {
                (Some(*there), times.chunks(2).map(|two| (two[0], two[1])).collect())
            }
            _ => (new.then_some(0), vec![]),
        };
        Away { file, there, times, unwritten: false, stale: false }
    }

    /// Notes that this node has a peer `now`, once a place of the draw. Its last final block is of the time `last`.
    pub fn here(&mut self, now: u64, last: u64) {
        if self.there.is_some_and(|there| now < there.saturating_add(PLACE)) {
            return;
        }
        // The blocks of the last moments before it left were on their way still.
        let left = self.there.filter(|there| now > there.saturating_add(KEPT));
        self.times.extend(left.map(|left| (left.saturating_sub(PLACE), now)));
        self.times.retain(|(_, back)| last.saturating_add(KEPT) < *back);
        self.times.drain(..self.times.len().saturating_sub(TIMES));
        self.there = Some(now);
        let written = self.writes();
        if let Err(e) = &written
            && !self.unwritten
        {
            eprintln!("when this node was away cannot be written down: {e}");
        }
        self.unwritten = written.is_err();
        // After a start the old time in it would make this one, with a peer, a time away.
        let deleted = || fs::remove_file(&self.file).is_ok() || !self.file.exists();
        self.stale = self.unwritten && !deleted();
    }

    fn writes(&self) -> io::Result<()> {
        let numbers = self.there.into_iter().chain(self.times.iter().flat_map(|(left, back)| [*left, *back]));
        let new = self.file.with_extension("new");
        let mut file = File::create(&new)?;
        file.write_all(numbers.map(|number| number.to_string() + "\n").collect::<String>().as_bytes())?;
        file.sync_all()?;
        fs::rename(new, &self.file)
    }

    /// Whether a block of the time `made` came while this node was away, and its proofs were gone when it was back.
    pub fn missed(&self, made: u64) -> bool {
        !self.stale && self.times.iter().any(|(left, back)| *left < made && made.saturating_add(KEPT) <= *back)
    }

    /// Whether one after a block of the time `last` may have.
    fn lies_after(&self, last: u64) -> bool {
        !self.stale && self.times.iter().any(|(_, back)| last.saturating_add(KEPT) < *back)
    }
}

/// The way from this node's last final block to that of a proof, or to the release's if there is none.
pub(crate) struct Behind {
    /// The proof, and the peer that brought it.
    proof: Option<(Final, SocketAddr)>,
    /// The final blocks between, the newest first, and the one before the last of them if its header is to come.
    way: Vec<Digest>,
    next: Option<Digest>,
    /// Those of them that are asked for without their payments' proofs.
    old: HashSet<Digest>,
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

    /// Whether the block `id` is taken without its payments' proofs.
    pub fn is_old(&self, id: &Digest) -> bool {
        self.old.contains(id)
    }

    /// The first is final.
    fn goes_on(&mut self) {
        self.way.pop();
        self.moved = Instant::now();
    }

    /// Takes those of the `headers` that the peer at `at` brings which are the next of the way, up to a block that is
    /// `here`, and notes which of them are `old`. Returns whether it brought all it could: as many as one message
    /// holds, each of the way, from the one it was asked for or all of them new, or the last there are. Another may have
    /// brought some of them since it was asked.
    fn takes(
        &mut self,
        at: SocketAddr,
        headers: &[Header],
        here: impl Fn(&Digest) -> bool,
        old: impl Fn(&Header) -> bool,
    ) -> bool {
        let (had, ids) = (self.way.len(), headers.iter().map(Header::id).collect::<Vec<_>>());
        let first = ids.iter().position(|id| self.next == Some(*id)).unwrap_or(ids.len());
        for (id, h) in ids.iter().zip(headers).skip(first) {
            if self.next != Some(*id) {
                break;
            }
            self.way.push(*id);
            self.old.extend(old(h).then_some(*id));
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
/// `list`: more than two thirds of their coins signed it. If they did not, it may still be a good one of relays that
/// are not known here; a signature that is not its relay's is false for every node.
fn shows(proof: &Final, list: &[([u8; 32], u64)], chain: &impl Chain) -> Shown {
    let listed = |relay: &[u8; 32]| list.iter().any(|(name, _)| name == relay);
    let known = proof.votes.iter().filter(|(relay, _)| listed(relay));
    let known: Vec<_> = known.filter_map(|vote| Some((chain.key(&vote.0)?, vote))).collect();
    let votes = known.iter().map(|(_, vote)| (*vote).clone()).collect();
    if !(Final { votes, ..proof.clone() }).enough(list) {
        return Shown::Dropped;
    }
    let signed = proof.signed();
    let own = known.iter().all(|(key, (_, signature))| keys::vote_verify(key, &signed, signature));
    if own { Shown::Final } else { Shown::Forged }
}

impl<W: Fn(&[u8; 32], &[u8]) -> [u8; 32] + Sync, P: Fn(Proved<'_>) -> bool + Sync> Node<W, P> {
    /// What to ask the peer at `from` after a `proof` of a decision later than this node's own: for the proof of that,
    /// or if this node is far behind, or was away, for the headers back from the block this one shows to be final.
    /// Nothing while it is on such a way, nor once one led to a block it does not take by itself ([`Node::keeps`]).
    ///
    /// # Errors
    /// [`Shown::Forged`] if a signature in it is not its relay's.
    pub(crate) fn falls_behind(
        &self,
        forks: &Forks,
        proof: &Final,
        from: SocketAddr,
        chain: &impl Chain,
    ) -> Result<Option<Message>, Shown> {
        let Some(last) = forks.last() else { return Ok(None) };
        let time = forks.header(&last.at.1).map_or(0, |h| h.time);
        // The first a node hears as it is back may be this: what it missed has to be known before it hears the way.
        lock(&self.away).here(self.now(), time);
        let mut making = lock(&self.making);
        if making.behind.is_some() || self.holds_back(forks) {
            return Ok(None);
        }
        let far = proof.after.0 >= last.at.0 + FAR || lock(&self.away).lies_after(time);
        let far = far && forks.state().course().is_some();
        // `shows` asks `chain` for keys alone. `known` and `fresh` take `making` themselves, which is held here: asked
        // for them, the node would stop.
        match if far { shows(proof, &last.voters, chain) } else { Shown::Dropped } {
            Shown::Final => {}
            Shown::Forged => return Err(Shown::Forged),
            Shown::Ahead | Shown::Dropped => return Ok(Some(Message::GetFinal(last.at.1))),
        }
        let (next, now) = (proof.after.1, Instant::now());
        let (proof, asked) = (Some((proof.clone(), from)), (next, now));
        let old = HashSet::new();
        making.behind = Some(Behind { proof, way: vec![], next: Some(next), old, from, asked, moved: now });
        Ok(Some(Message::GetRan(next)))
    }

    /// The block the release names, if it is one since relays make them that this node has yet to come to: it is not
    /// final here, and this node's last final one, once a relay's may be next, is of no later step.
    pub(crate) fn goes_to(forks: &Forks) -> Option<Digest> {
        let (height, id) = forks.release()?;
        let step = forks.last().and_then(|last| forks.step(&last.at.1))?;
        (step <= height && forks.state().course().is_some() && !forks.is_final(&id)).then_some(id)
    }

    /// Begins the way to the release's block, if this node has yet to come to that and a peer is there to ask.
    fn sets_out(&self) {
        let peers = self.voters();
        let forks = self.chain();
        let mut making = lock(&self.making);
        if making.behind.is_some() || self.holds_back(&forks) {
            return;
        }
        let Some((next, from)) = Self::goes_to(&forks).zip(peers.first().copied()) else { return };
        let (asked, moved, old) = ((next, Instant::now()), Instant::now(), HashSet::new());
        making.behind = Some(Behind { proof: None, way: vec![], next: Some(next), old, from, asked, moved });
        drop((making, forks));
        self.send(|to| *to == from, &Message::GetRan(next).encode());
    }

    /// Says in the log, once, that no peer gives a way to the release's block.
    fn lacks(&self) {
        let Some((height, id)) = self.chain().release() else { return };
        if !self.lacked.swap(true, Relaxed) {
            eprintln!(
                "no peer leads this node's chain to the block its release names at height {height}, {}: until one \
                 does, this chain may not be the network's. The node goes on asking.",
                hex(&id)
            );
        }
    }

    /// Takes the headers of the way that the peer at `at` brings, each of which names the next.
    pub(crate) fn ran(&self, at: SocketAddr, headers: &[Header]) {
        let peers = self.voters();
        let forks = self.chain();
        let mut making = lock(&self.making);
        let Some(behind) = &mut making.behind else { return };
        let on = |id: &Digest| forks.number(id).and_then(|at| forks.at(usize::try_from(at).ok()?)) == Some(*id);
        // The last mined block before relays make them may be known here and another be on this node's chain.
        let last = |h: &Header| h.difficulty > 0 && h.height + 1 == money::RELAYS_FROM;
        let here = |id: &Digest| on(id) || forks.header(id).as_ref().is_some_and(last);
        let away = lock(&self.away);
        let old = |h: &Header| h.difficulty == 0 && !forks.archives() && away.missed(h.time);
        let full = behind.takes(at, headers, here, old);
        drop(away);
        if full {
            behind.moved = Instant::now();
        }
        // Headers nobody asked it for give a peer no turn: it could take that of one that answers, and then say
        // nothing.
        let asks = if at == behind.from && full {
            behind.asks(at)
        } else if at == behind.from && (behind.proof.is_some() || !headers.is_empty()) {
            // No peer said that it has the release's block. One that brings none of its way is waited for as if it had
            // said nothing, or those that lack it would be asked in turn as fast as they answer.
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

    /// Makes final what has come of the way, asks for more of it, and once it is gone takes the proof it led to, or
    /// asks for the one after the release's block.
    pub(crate) fn catches_up(&self) {
        if lock(&self.making).behind.is_none() {
            return self.sets_out();
        }
        let (mut forks, mut votes) = (self.chain(), lock(&self.votes));
        loop {
            let oldest = lock(&self.making).behind.as_ref().map_or_else(Vec::new, Behind::oldest);
            let Some(&id) = oldest.first() else { break };
            if !forks.is_final(&id) {
                if lock(&self.making).behind.as_ref().is_some_and(|behind| behind.is_old(&id)) {
                    forks.trusts(id);
                }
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
            let Some((proof, brought)) = proof else {
                let after = lock(&self.votes).after().1;
                return self.says(None, &Message::GetFinal(after));
            };
            // Only now is each of its signatures checked: some may be of relays that were not known when it came.
            let _ = self.proves(&proof, brought);
            return self.wants(from);
        }
        let peers = self.voters();
        let mut making = lock(&self.making);
        let Some(behind) = &mut making.behind else { return };
        let (from, time) = (behind.from, STUCK * u32::try_from(peers.len() + 2).unwrap_or(u32::MAX));
        if behind.moved.elapsed() >= time {
            let named = behind.proof.is_none();
            making.behind = None;
            making.proves(None, None);
            drop(making);
            if named {
                self.lacks();
            }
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
        let proof = None;
        let (next, asked) = (Some(first), (first, now));
        let mut behind = Behind { proof, way: vec![], next, old: HashSet::new(), from: one, asked, moved: now };
        let takes =
            |behind: &mut Behind, at, headers: &[Header]| behind.takes(at, headers, |id| *id == [0; 64], |_| false);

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

    #[test]
    fn a_block_is_missed_only_if_it_was_made_while_the_node_was_away_and_its_proofs_were_gone_when_it_was_back() {
        let dir = std::env::temp_dir().join(format!("coin-away-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let _ = fs::remove_file(dir.join("away"));
        let (left, back) = (1_000_000, 1_000_000 + 10 * KEPT);
        let mut away = Away::open(&dir, false);
        assert!(!away.missed(left), "what is not known is no time away");
        away.here(left, left);
        // Stopped, asleep or without a peer: all the same.
        let mut away = Away::open(&dir, false);
        away.here(back, left);
        let end = back - KEPT;
        for (made, missed) in [(left - PLACE, false), (left - PLACE + 1, true), (end, true), (end + 1, false)] {
            assert_eq!(away.missed(made), missed, "{made}");
        }
        // It stops again on the way, for long and for a moment: what came while it had a peer is not of either time.
        away.here(back + PLACE, left);
        let mut away = Away::open(&dir, false);
        away.here(back + PLACE + KEPT, left);
        assert!(away.missed(end) && !away.missed(back) && away.times.len() == 1);
        let again = back + PLACE + 5 * KEPT;
        away.here(again, left);
        assert!(away.missed(end) && !away.missed(back) && away.missed(again - KEPT));
        // Past the first.
        away.here(again + PLACE, back);
        assert!(!away.missed(end) && away.missed(again - KEPT) && away.lies_after(back) && !away.lies_after(again));
        // Whatever stands in the file, the node knows no more than it says; a new one was away until now.
        fs::write(dir.join("away"), "7\n8\n").unwrap();
        assert!(Away::open(&dir, false).there.is_none());
        let mut new = Away::open(&dir, true);
        new.here(back, 0);
        assert!(new.missed(1) && new.missed(end) && !new.missed(end + 1));
        fs::remove_dir_all(dir).unwrap();
    }

    /// The node has a peer all the time, and writes that down no more: after a start it does not count as away.
    #[test]
    fn a_time_with_a_peer_that_cannot_be_written_down_is_no_time_away_after_a_start() {
        let dir = std::env::temp_dir().join(format!("coin-away-unwritten-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let (from, late) = (1_000_000, 1_000_000 + 5 * KEPT);
        let mut away = Away::open(&dir, false);
        away.here(from, from);
        fs::create_dir(dir.join("away.new")).unwrap();
        away.here(from + PLACE, from);
        assert!(!dir.join("away").exists());
        let mut away = Away::open(&dir, false);
        away.here(late, from);
        assert!(!away.missed(from + 2 * PLACE));

        // Nor is anything missed while what stands there can be neither written nor deleted.
        fs::remove_dir(dir.join("away.new")).unwrap();
        away.here(late + PLACE, from);
        let back = late + 5 * KEPT;
        away.here(back, from);
        assert!(away.missed(late + 2 * PLACE) && away.lies_after(from));
        fs::remove_file(dir.join("away")).unwrap();
        fs::create_dir_all(dir.join("away").join("in the way")).unwrap();
        away.here(back + PLACE, from);
        assert!(!away.missed(late + 2 * PLACE) && !away.lies_after(from));
        fs::remove_dir_all(dir.join("away")).unwrap();
        away.here(back + 2 * PLACE, from);
        assert!(away.missed(late + 2 * PLACE) && away.lies_after(from));
        fs::remove_dir_all(dir).unwrap();
    }
}
