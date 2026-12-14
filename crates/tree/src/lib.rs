//! The commitment tree: binary, depth 40, append only (spec: "Transaction and spend circuit").
//!
//! A node keeps only the frontier, the last left child on each level, so an append costs 40 hashes and nothing grows
//! with the tree. Each wallet keeps the paths of its own notes. Empty leaves are 64 zero bytes; no commitment is.

use hash::{Digest, Tag, pair};

/// Levels from leaf to root: room for 2^40 commitments, thousands of years of full blocks.
pub const DEPTH: usize = 40;

/// Bytes of an encoded tree.
pub const ENCODED: usize = 8 + 64 + DEPTH * 64;

/// The root a header carries over every pool's tree, the first pool's first (spec: "The pool schedule").
#[must_use]
pub fn over(roots: &[Digest]) -> Digest {
    hash::hash(Tag::Pools, &roots.iter().map(|root| &root[..]).collect::<Vec<_>>())
}

/// The tree, kept as its frontier.
#[derive(Clone, PartialEq, Eq)]
pub struct Tree {
    size: u64,
    root: Digest,
    left: [Digest; DEPTH],
    empty: [Digest; DEPTH],
}

impl Default for Tree {
    fn default() -> Self {
        let mut empty = [[0; 64]; DEPTH];
        for level in 1..DEPTH {
            empty[level] = pair(Tag::Node, &empty[level - 1], &empty[level - 1]);
        }
        let root = pair(Tag::Node, &empty[DEPTH - 1], &empty[DEPTH - 1]);
        Tree { size: 0, root, left: [[0; 64]; DEPTH], empty }
    }
}

impl Tree {
    /// How many commitments the tree holds.
    #[must_use]
    pub fn size(&self) -> u64 {
        self.size
    }

    /// The root: what a transaction names as its anchor.
    #[must_use]
    pub fn root(&self) -> Digest {
        self.root
    }

    /// Adds `cm` and returns its position, or `None` once all 2^40 places are taken.
    pub fn append(&mut self, cm: Digest) -> Option<u64> {
        if self.size >> DEPTH != 0 {
            return None;
        }
        let mut node = cm;
        for level in 0..DEPTH {
            node = if self.size >> level & 1 == 0 {
                self.left[level] = node;
                pair(Tag::Node, &node, &self.empty[level])
            } else {
                pair(Tag::Node, &self.left[level], &node)
            };
        }
        self.root = node;
        self.size += 1;
        Some(self.size - 1)
    }

    /// The path of the commitment added last: its siblings, leaf first, as [`holds`] takes them.
    #[must_use]
    pub fn path(&self) -> [Digest; DEPTH] {
        let last = self.size.saturating_sub(1);
        std::array::from_fn(|level| if last >> level & 1 == 0 { self.empty[level] } else { self.left[level] })
    }

    /// The tree as bytes, for a node to save: its size, its root and the frontier.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        [&self.size.to_le_bytes()[..], &self.root, self.left.as_flattened()].concat()
    }

    /// The tree [`Tree::encode`] wrote. The bytes are trusted to be a tree's: nothing here checks the root.
    #[must_use]
    pub fn decode(b: &[u8; ENCODED]) -> Tree {
        let (size, rest) = b.split_first_chunk().unwrap_or((&[0; 8], &[]));
        let (root, rest) = rest.split_first_chunk().unwrap_or((&[0; 64], &[]));
        let mut tree = Tree { size: u64::from_le_bytes(*size), root: *root, ..Tree::default() };
        tree.left.as_flattened_mut().copy_from_slice(rest);
        tree
    }
}

/// Whether `cm` sits at `position` under `root`, given its path (the siblings, leaf first). The spend proof shows
/// exactly this, without revealing `cm`, `position` or the path.
#[must_use]
pub fn holds(root: &Digest, cm: &Digest, position: u64, path: &[Digest; DEPTH]) -> bool {
    let top = path.iter().enumerate().fold(*cm, |node, (level, sibling)| {
        if position >> level & 1 == 0 { pair(Tag::Node, &node, sibling) } else { pair(Tag::Node, sibling, &node) }
    });
    top == *root
}

/// Brings `path`, of the commitment at `position`, up to date with `tree`, which has just had the later `cm` added.
/// A wallet does this for each note it holds as each commitment arrives, so its paths always lead to the newest
/// root. One sibling changes: the one whose part of the tree `cm` fell in.
pub fn follow(path: &mut [Digest; DEPTH], position: u64, tree: &Tree, cm: &Digest) {
    let (last, siblings) = (tree.size.saturating_sub(1), tree.path());
    let mut node = *cm;
    for level in 0..DEPTH {
        if (position >> level) ^ (last >> level) == 1 {
            path[level] = node;
            return;
        }
        let sibling = &siblings[level];
        node = if last >> level & 1 == 0 { pair(Tag::Node, &node, sibling) } else { pair(Tag::Node, sibling, &node) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The path of `position`, worked out from every leaf, the slow way a wallet never needs to.
    fn path(leaves: &[Digest], position: usize) -> [Digest; DEPTH] {
        let empty = Tree::default().empty;
        let (mut level, mut i) = (leaves.to_vec(), position);
        std::array::from_fn(|l| {
            let sibling = level.get(i ^ 1).copied().unwrap_or(empty[l]);
            level = level.chunks(2).map(|c| pair(Tag::Node, &c[0], c.get(1).unwrap_or(&empty[l]))).collect();
            i /= 2;
            sibling
        })
    }

    fn leaves(n: u8) -> Vec<Digest> {
        (1..=n).map(|i| [i; 64]).collect()
    }

    #[test]
    fn every_leaf_has_a_path_to_the_root() {
        let mut tree = Tree::default();
        let leaves = leaves(7);
        for (i, cm) in leaves.iter().enumerate() {
            assert_eq!(tree.append(*cm), Some(i as u64));
        }
        for (i, cm) in leaves.iter().enumerate() {
            assert!(holds(&tree.root(), cm, i as u64, &path(&leaves, i)));
        }
    }

    #[test]
    fn a_path_followed_leads_to_every_later_root() {
        let (mut tree, mut paths) = (Tree::default(), Vec::new());
        let leaves = leaves(11);
        for cm in &leaves {
            tree.append(*cm);
            for (position, path) in (0..).zip(&mut paths) {
                follow(path, position, &tree, cm);
            }
            paths.push(tree.path());
            for (position, path) in paths.iter().enumerate() {
                assert!(holds(&tree.root(), &leaves[position], position as u64, path));
            }
        }
        assert!((0..11).all(|i| paths[i] == path(&leaves, i)));
    }

    #[test]
    fn a_wrong_place_or_leaf_does_not_hold() {
        let mut tree = Tree::default();
        let leaves = leaves(4);
        for cm in &leaves {
            tree.append(*cm);
        }
        assert!(!holds(&tree.root(), &leaves[1], 2, &path(&leaves, 1)));
        assert!(!holds(&tree.root(), &[9; 64], 1, &path(&leaves, 1)));
    }

    #[test]
    fn a_full_tree_takes_no_more() {
        let mut tree = Tree { size: 1 << DEPTH, ..Tree::default() };
        assert_eq!(tree.append([1; 64]), None);
    }
}
