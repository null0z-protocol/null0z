//! This relay's own links for the draw (spec: "Relays make the blocks"): each of its chains is hashed once, on a thread
//! of its own, so that a link is there when its place opens.

use super::{Node, Proved, lock};
use keys::{Identity, node_name};
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::thread;
use turns::{EPOCH, Kept, LINKS, Link};
use zeroize::Zeroizing;

/// How many links a chain has left when the log says so: half a year of places.
const FEW: u64 = if chain::TARGET < 60 { EPOCH } else { 262_080 };

/// A chain by the time its word was good until, with its links once they are hashed.
type Chain = (u64, Option<Kept>);

/// This relay's chains.
#[derive(Default)]
pub(crate) struct Chains {
    kept: Arc<Mutex<Vec<Chain>>>,
    /// Whether the log has said that few are left.
    few: AtomicBool,
}

impl Chains {
    /// Has the chains of these `words` hashed that are not yet, one at a time and the first first, and lets go of all
    /// others.
    pub fn makes(&self, relay: &Identity, words: &[u64]) {
        let mut kept = lock(&self.kept);
        kept.retain(|(word, _)| words.contains(word));
        let new = words.iter().find(|word| kept.iter().all(|(had, _)| had != *word));
        let Some(word) = new.filter(|_| kept.iter().all(|(_, links)| links.is_some())).copied() else { return };
        kept.push((word, None));
        drop(kept);
        let (name, seed, kept) = (node_name(relay.key()), relay.links(word), Arc::clone(&self.kept));
        thread::spawn(move || {
            let links = Kept::new(&name, &seed);
            if let Some(chain) = lock(&kept).iter_mut().find(|(of, _)| *of == word) {
                chain.1 = Some(links);
            }
        });
    }

    /// Has the chain of that `word` be hashed still for as long as it is held `back`, and begun after that.
    #[cfg(all(test, feature = "relay-blocks"))]
    pub fn holds(&self, word: u64, back: bool) {
        *lock(&self.kept) = back.then_some((word, None)).into_iter().collect();
    }

    /// The words whose chains are here, each with whether its chain is hashed.
    #[cfg(all(test, feature = "relay-blocks"))]
    pub fn words(&self) -> Vec<(u64, bool)> {
        lock(&self.kept).iter().map(|(word, links)| (*word, links.is_some())).collect()
    }

    /// The link `down` below the end of the chain of that `word` of the relay `name`, once it is hashed.
    pub fn link(&self, name: &[u8; 32], word: u64, down: u64) -> Option<Zeroizing<Link>> {
        let kept = lock(&self.kept);
        kept.iter().find(|(of, _)| *of == word)?.1.as_ref().map(|links| links.link(name, down))
    }
}

impl<W: Fn(&[u8; 32], &[u8]) -> [u8; 32] + Sync, P: Fn(Proved<'_>) -> bool + Sync> Node<W, P> {
    /// Shows the link for `place`, which is this relay's: it lies `down` below the end of the chain of its `word`. If
    /// there is none the log says why, the `first` time it looks. Returns whether to look again: it is hashed still.
    pub(crate) fn own(&self, place: u64, (word, down): (u64, Option<u64>), first: bool) -> bool {
        let passes = |why: &str| {
            if first {
                eprintln!("place {place} of the draw is this relay's, and passes by without its link: {why}");
            }
        };
        let Some(down) = down else {
            passes("its chain has none that counts any more. Its bond needs a new word (node --word)");
            return false;
        };
        if LINKS - down < FEW && !self.links.few.swap(true, Relaxed) {
            eprintln!(
                "{} links for the draw are left: then this relay's bond needs a new word (node --word)",
                LINKS - down
            );
        }
        let link = self.links.link(&node_name(self.identity.key()), word, down);
        if let Some(link) = &link {
            let _ = self.shows(None, place, link);
        } else {
            passes("its chain is still hashed, once at each start and for each new word");
        }
        link.is_none()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    /// With the test network's numbers alone: with the main ones it hashes for seconds.
    #[test]
    fn each_chain_is_hashed_once_the_one_that_counts_first_and_let_go_once_the_course_has_it_no_more() {
        if LINKS > 100_000 {
            return;
        }
        let (relay, chains) = (Identity::new([7; 32]), Chains::default());
        let name = node_name(relay.key());
        let has = |word: u64| {
            let link: Option<hash::Digest> = chains.link(&name, word, 3).map(|link| *link);
            assert!(link.is_none_or(|link| link == *turns::link(&name, &relay.links(word), 3)));
            link.is_some()
        };
        let words = || lock(&chains.kept).iter().map(|(word, _)| *word).collect::<Vec<_>>();
        lock(&chains.kept).push((5, None)); // being hashed, for as long as the test looks
        chains.makes(&relay, &[5, 9]);
        assert_eq!(words(), [5], "the next waits until the first is hashed");
        chains.makes(&relay, &[]);
        chains.makes(&relay, &[5, 9]);
        assert_eq!(words(), [5], "the first that counts goes first");
        let start = Instant::now();
        while !(has(5) && has(9)) {
            chains.makes(&relay, &[5, 9]);
            assert!(start.elapsed() < Duration::from_secs(20));
            thread::sleep(Duration::from_millis(1));
        }
        chains.makes(&relay, &[9]);
        assert!(words() == [9] && has(9) && !has(5));
        chains.makes(&relay, &[]);
        assert!(words().is_empty(), "none for a node that has no chain");
    }
}
