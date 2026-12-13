//! What a relay holds, counted by circuit and in the order it came (`docs/network.md`, "Circuits in the node"): so
//! when it holds more than it may, it lets go of the circuit whose oldest item has waited longest, as Tor's
//! out-of-memory handler does, found without looking through them all. Letting go of the circuit with the most
//! would let an attacker pick the victim: its own circuits stay small and an honest bulk transfer is the largest.

use std::collections::{BTreeSet, HashMap, VecDeque};
use std::hash::Hash;

/// Items held under keys, each numbered as it came.
pub struct Ages<K> {
    next: u64,
    items: HashMap<K, VecDeque<u64>>,
    oldest: BTreeSet<(u64, K)>,
    len: usize,
}

impl<K> Default for Ages<K> {
    fn default() -> Self {
        Self { next: 0, items: HashMap::new(), oldest: BTreeSet::new(), len: 0 }
    }
}

impl<K: Copy + Ord + Hash> Ages<K> {
    /// One more item under `key`.
    pub fn push(&mut self, key: K) {
        let items = self.items.entry(key).or_default();
        if items.is_empty() {
            self.oldest.insert((self.next, key));
        }
        items.push_back(self.next);
        self.next += 1;
        self.len += 1;
    }

    /// The `count` oldest items under `key` are gone, or all it has if fewer.
    pub fn pop(&mut self, key: K, count: usize) {
        let Some(items) = self.items.get_mut(&key) else { return };
        if let Some(first) = items.front() {
            self.oldest.remove(&(*first, key));
        }
        let count = count.min(items.len());
        items.drain(..count);
        self.len -= count;
        match items.front() {
            Some(first) => _ = self.oldest.insert((*first, key)),
            None => _ = self.items.remove(&key),
        }
    }

    /// Every item under `key` is gone.
    pub fn remove(&mut self, key: K) {
        self.pop(key, usize::MAX);
    }

    /// How many items `key` has.
    #[must_use]
    pub fn count(&self, key: K) -> usize {
        self.items.get(&key).map_or(0, VecDeque::len)
    }

    /// How many items there are in all.
    #[must_use]
    pub fn len(&self) -> usize {
        self.len
    }

    /// Whether there are none.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// The key whose oldest item is the oldest of all.
    #[must_use]
    pub fn oldest(&self) -> Option<K> {
        self.oldest.first().map(|(_, key)| *key)
    }

    /// The keys that have items.
    pub fn keys(&self) -> impl Iterator<Item = &K> {
        self.items.keys()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_oldest_is_the_key_that_has_waited_longest_not_the_one_with_most() {
        let mut ages = Ages::default();
        ages.push('a');
        for _ in 0..10 {
            ages.push('b');
        }
        assert_eq!((ages.oldest(), ages.count('b'), ages.len()), (Some('a'), 10, 11));
        ages.pop('a', 1);
        assert_eq!(ages.oldest(), Some('b'));
        ages.push('a');
        ages.pop('b', 4);
        assert_eq!((ages.oldest(), ages.count('b')), (Some('b'), 6));
        ages.remove('b');
        assert_eq!((ages.oldest(), ages.len()), (Some('a'), 1));
        ages.remove('a');
        assert!(ages.is_empty() && ages.oldest().is_none() && ages.keys().next().is_none());
    }
}
