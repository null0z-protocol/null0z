//! A set of entries under one root, the same whatever order they came in (spec: "The state in every block").
//!
//! At most `GROUP` entries are one hash of them all; more are two halves, parted by the next bit of their places. So a
//! change costs its group and one hash for each level above it, and a group with the halves beside its path shows
//! whoever has the root what stands at a place, or that nothing does.

use hash::{Digest, Tag, hash, pair};
use std::collections::{BTreeMap, HashMap};

/// Entries that are hashed as one group at most.
const GROUP: usize = 16;

/// Entries of `N` bytes, each at a place of its own: a hash, so that nobody chooses how places lie.
#[derive(Clone, PartialEq, Eq)]
pub struct Set<const N: usize> {
    /// What a group of this set is hashed under, so that it is none of another set's.
    tag: Tag,
    entries: BTreeMap<Digest, [u8; N]>,
    /// The root of every part with more than `GROUP` entries, by the bits its places share: how many, and those bits
    /// with zeros after them.
    forks: HashMap<(u16, Digest), Digest>,
    root: Digest,
}

impl<const N: usize> Set<N> {
    /// The set of `entries`, its groups hashed under `tag`.
    #[must_use]
    pub fn of(tag: Tag, entries: impl IntoIterator<Item = (Digest, [u8; N])>) -> Self {
        let mut set = Set { tag, entries: entries.into_iter().collect(), forks: HashMap::new(), root: [0; 64] };
        set.root = set.part(0, [0; 64], &[]);
        set
    }

    /// The root of all entries.
    #[must_use]
    pub fn root(&self) -> Digest {
        self.root
    }

    /// Whether anything stands at `place`.
    #[must_use]
    pub fn contains(&self, place: &Digest) -> bool {
        self.entries.contains_key(place)
    }

    /// The places at which something stands, in order.
    pub fn places(&self) -> impl ExactSizeIterator<Item = &Digest> {
        self.entries.keys()
    }

    /// Puts at each place what comes with it, or with none takes away what stands there.
    pub fn change(&mut self, entries: impl IntoIterator<Item = (Digest, Option<[u8; N]>)>) {
        let mut changed = Vec::new();
        for (place, entry) in entries {
            match entry {
                Some(entry) => drop(self.entries.insert(place, entry)),
                None => drop(self.entries.remove(&place)),
            }
            changed.push(place);
        }
        if !changed.is_empty() {
            changed.sort_unstable();
            self.root = self.part(0, [0; 64], &changed);
        }
    }

    /// The root of the entries whose places begin with the first `bits` bits of `from`, those at `changed` being new.
    fn part(&mut self, bits: u16, from: Digest, changed: &[Digest]) -> Digest {
        if let Some(root) = self.forks.get(&(bits, from)).filter(|_| changed.is_empty()) {
            return *root;
        }
        let group: Vec<_> = self.entries.range(from..=last(bits, from)).take(GROUP + 1).collect();
        if group.len() <= GROUP {
            let parts = group.iter().flat_map(|(place, entry)| [&place[..], &entry[..]]);
            let root = hash(self.tag, &parts.filter(|part| !part.is_empty()).collect::<Vec<_>>());
            self.forget(bits, from);
            return root;
        }
        let right = turned(bits, from);
        let (before, after) = changed.split_at(changed.partition_point(|place| *place < right));
        let root = pair(Tag::Fork, &self.part(bits + 1, from, before), &self.part(bits + 1, right, after));
        self.forks.insert((bits, from), root);
        root
    }

    /// Drops the roots kept of a part that is a group now.
    fn forget(&mut self, bits: u16, from: Digest) {
        if self.forks.remove(&(bits, from)).is_some() {
            self.forget(bits + 1, from);
            self.forget(bits + 1, turned(bits, from));
        }
    }
}

/// `place` with its bit `bit` set, the first bit being the highest of the first byte.
fn turned(bit: u16, mut place: Digest) -> Digest {
    place[usize::from(bit / 8)] |= 0x80 >> (bit % 8);
    place
}

/// The last place that begins with the first `bits` bits of `place`.
fn last(bits: u16, mut place: Digest) -> Digest {
    if let Some((byte, after)) = place[usize::from(bits / 8)..].split_first_mut() {
        *byte |= 0xff >> (bits % 8);
        after.fill(0xff);
    }
    place
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The root as the rule has it, from all the entries at once.
    fn plain<const N: usize>(tag: Tag, entries: &[(Digest, [u8; N])], bit: usize) -> Digest {
        if entries.len() <= 16 {
            let parts = entries
                .iter()
                .flat_map(|(place, entry)| if N == 0 { vec![&place[..]] } else { vec![&place[..], entry] });
            return hash(tag, &parts.collect::<Vec<_>>());
        }
        let half = |side| -> Vec<_> {
            entries.iter().filter(|(place, _)| place[bit / 8] >> (7 - bit % 8) & 1 == side).copied().collect()
        };
        pair(Tag::Fork, &plain(tag, &half(0), bit + 1), &plain(tag, &half(1), bit + 1))
    }

    fn holds<const N: usize>(set: &Set<N>) {
        let entries: Vec<_> = set.entries.iter().map(|(place, entry)| (*place, *entry)).collect();
        assert_eq!(set.root(), plain(set.tag, &entries, 0), "{} entries", entries.len());
        assert!(*set == Set::of(set.tag, entries), "nothing is kept that a set made anew has not");
    }

    /// Place `n`, those of one `near` alike in their first 40 bits.
    fn place(n: u64, near: u8) -> Digest {
        let mut place = hash(Tag::Entry, &[&n.to_le_bytes()]);
        if near > 0 {
            place[..5].fill(near);
        }
        place
    }

    #[test]
    fn the_root_is_the_rules_after_every_change() {
        let mut set = Set::<64>::of(Tag::SetEntries, []);
        assert_eq!(set.root(), hash(Tag::SetEntries, &[]), "the empty set's");
        let mut roots = vec![set.root()];
        // Up past where a group parts, one at a time and many at once, among them places that part late; then back down.
        let steps: [(core::ops::Range<u64>, u8); 7] =
            [(0..15, 0), (15..16, 0), (16..17, 0), (17..60, 0), (60..90, 3), (90..107, 0xff), (107..700, 0)];
        for (step, near) in steps.clone() {
            set.change(step.map(|n| (place(n, near), Some([1; 64]))));
            holds(&set);
            roots.push(set.root());
        }
        set.change([(place(3, 0), Some([2; 64]))]);
        assert_ne!(set.root(), roots[7], "an entry changed where it stands");
        set.change([(place(3, 0), Some([1; 64])), (place(9_999, 0), None)]);
        assert_eq!(set.root(), roots[7], "changed back, and nothing taken where nothing stood");
        for (at, (step, near)) in steps.into_iter().enumerate().rev() {
            set.change(step.map(|n| (place(n, near), None)));
            holds(&set);
            assert_eq!(set.root(), roots[at], "back to what it was");
        }
        assert!(set.forks.is_empty());
    }

    #[test]
    fn sets_of_one_kind_are_none_of_another() {
        let places: Vec<_> = (0..40).map(|n| (place(n, 0), [])).collect();
        let (spent, bonds) = (Set::<0>::of(Tag::SetSpent, places.clone()), Set::<0>::of(Tag::SetBonds, places.clone()));
        holds(&spent);
        assert_ne!(spent.root(), bonds.root());
        assert!(spent.contains(&place(39, 0)) && !spent.contains(&place(40, 0)));
        assert_eq!(spent.places().len(), 40);
        // One entry with its bytes, and two places without: the same bytes hashed, under two tags.
        let (one, two) = (place(1, 0), place(2, 0));
        let entry = Set::<64>::of(Tag::SetEntries, [(one.min(two), one.max(two))]);
        assert_ne!(entry.root(), Set::<0>::of(Tag::SetSpent, [(one, []), (two, [])]).root());
    }
}
