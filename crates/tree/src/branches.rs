//! What a wallet keeps of a tree to bring a path it is handed up to its own root (spec: "Private sales").

use crate::{DEPTH, Tree};
use hash::{Digest, Tag, pair};
use std::ops::Range;

/// The levels of a branch, which holds `2^NEAR` leaves.
pub const NEAR: usize = 8;

/// The roots of a tree's full branches, and the leaves of the last one until it is full. No later leaf changes a full
/// branch, so the first `NEAR` siblings of a leaf in one are its path for good: the others follow from the roots, under
/// whatever root the tree has by then.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Branches {
    full: Vec<Digest>,
    last: Vec<Digest>,
}

impl Branches {
    /// Takes the tree's next leaf.
    pub fn append(&mut self, leaf: Digest) {
        self.last.push(leaf);
        if self.last.len() == 1 << NEAR {
            self.full.push(climb(std::mem::take(&mut self.last), 0, 0..NEAR).1);
        }
    }

    /// The path of the leaf at `position` under the tree's root, of which `near` is the first `NEAR` siblings: they are
    /// not read while the leaf's branch is the last. `None` for a place with no leaf. Only [`crate::holds`] says whether
    /// `near` was right.
    #[must_use]
    pub fn path(&self, position: u64, near: &[Digest; NEAR]) -> Option<[Digest; DEPTH]> {
        let (branch, at) = (usize::try_from(position >> NEAR).ok()?, usize::try_from(position % (1 << NEAR)).ok()?);
        let (first, root) = climb(self.last.clone(), at, 0..NEAR);
        let near = if branch == self.full.len() && at < self.last.len() {
            first
        } else {
            (branch < self.full.len()).then(|| near.to_vec())?
        };
        let last = (!self.last.is_empty()).then_some(root);
        let roots = self.full.iter().copied().chain(last).collect();
        [near, climb(roots, branch, NEAR..DEPTH).0].concat().try_into().ok()
    }

    /// How many leaves the branch of the leaf at `position` still lacks, 0 for a full one.
    #[must_use]
    pub fn lacks(&self, position: u64) -> usize {
        if position >> NEAR < self.full.len() as u64 { 0 } else { (1 << NEAR) - self.last.len() }
    }

    /// The branches as bytes, for a wallet to save.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        [self.full.as_flattened(), self.last.as_flattened()].concat()
    }

    /// What [`Branches::encode`] wrote for a tree of `size` leaves, or `None` if the bytes are not that many.
    #[must_use]
    pub fn decode(b: &[u8], size: u64) -> Option<Branches> {
        let (all, odd) = b.as_chunks::<64>();
        let (full, last) = all.split_at_checked(usize::try_from(size >> NEAR).ok()?)?;
        let whole = odd.is_empty() && last.len() as u64 == size % (1 << NEAR);
        whole.then(|| Branches { full: full.to_vec(), last: last.to_vec() })
    }
}

/// The siblings, from the first of `levels` on, over the node at `at` among `nodes`, all there are of that level, and the
/// node over them all at the end.
fn climb(mut nodes: Vec<Digest>, mut at: usize, levels: Range<usize>) -> (Vec<Digest>, Digest) {
    let empty = Tree::default().empty;
    let up = |level: usize| {
        let sibling = nodes.get(at ^ 1).copied().unwrap_or(empty[level]);
        nodes = nodes.chunks(2).map(|two| pair(Tag::Node, &two[0], two.get(1).unwrap_or(&empty[level]))).collect();
        at /= 2;
        sibling
    };
    let siblings = levels.map(up).collect();
    (siblings, nodes.first().copied().unwrap_or([0; 64]))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{follow, holds};

    /// Leaves enough for two full branches and a part of a third, each branch's own path kept as a wallet keeps it.
    #[test]
    fn a_path_handed_over_long_ago_is_brought_to_the_newest_root() {
        let leaf = |i: usize| hash::hash(Tag::Leaf, &[&i.to_le_bytes()]);
        let (mut tree, mut branches) = (Tree::default(), Branches::default());
        // The leaves whose paths are kept, and the first siblings of each when its branch was full.
        let (watched, mut paths, mut handed) = ([0, 5, 255, 256, 300, 511, 512, 700], vec![], vec![]);
        for i in 0..702 {
            tree.append(leaf(i)).unwrap();
            branches.append(leaf(i));
            follow(paths.iter_mut().map(|(at, path)| (*at as u64, path)), &tree, &leaf(i));
            if watched.contains(&i) {
                paths.push((i, tree.path()));
            }
            if (i + 1) % (1 << NEAR) == 0 {
                let near = |path: &[Digest; DEPTH]| *path.first_chunk::<NEAR>().unwrap();
                let full = paths.iter().filter(|(at, _)| at >> NEAR == i >> NEAR);
                handed.extend(full.map(|(at, path)| (*at, near(path))));
            }
            if i % 50 == 0 || i > 698 {
                assert_eq!(Branches::decode(&branches.encode(), tree.size()), Some(branches.clone()), "{i}");
                for (at, path) in &paths {
                    let near = handed.iter().find(|(of, _)| of == at).map_or([[1; 64]; NEAR], |(_, near)| *near);
                    assert_eq!(branches.path(*at as u64, &near).as_ref(), Some(path), "{at} after {i}");
                    let full = (at >> NEAR) < (i + 1) >> NEAR;
                    assert_eq!(branches.lacks(*at as u64) == 0, full, "{at} after {i}");
                }
            }
        }
        assert_eq!(handed.len(), 6);
        let wrong = branches.path(5, &[[1; 64]; NEAR]).unwrap();
        assert!(!holds(&tree.root(), &leaf(5), 5, &wrong), "siblings that were never its own");
        for beyond in [702, 767, 768, 5_000, u64::MAX] {
            assert_eq!(branches.path(beyond, &[[0; 64]; NEAR]), None, "{beyond}");
        }
        for size in [0, 256, 701, 703, 958, u64::MAX] {
            assert_eq!(Branches::decode(&branches.encode(), size), None, "{size}");
        }
        assert_eq!(Branches::decode(&branches.encode()[1..], 702), None);
        assert_eq!(Branches::default().path(0, &[[0; 64]; NEAR]), None);
    }
}
