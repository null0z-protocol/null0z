//! The roots a transaction may name (spec: "Relays make the blocks", *No root is let go*): a list in their order, and
//! beside it how many entries hold each, since every payment asks and the list may be a year's.

use super::{ANCHORS, ROOTS};
use hash::Digest;
use std::collections::{HashMap, VecDeque};

/// The roots a block or a step left, each with its pool.
pub(super) type Roots = Vec<(u32, Digest)>;

/// The list, the oldest first.
#[derive(Clone, Default, PartialEq, Eq)]
pub(super) struct Anchors {
    pub list: VecDeque<Roots>,
    /// How many entries hold each root.
    held: HashMap<(u32, Digest), usize>,
    /// How many roots the entries hold together.
    pub roots: usize,
}

impl Anchors {
    /// Those of `list`.
    pub fn of(list: Vec<Roots>) -> Anchors {
        let mut anchors = Anchors::default();
        for roots in list {
            anchors.push_back(roots);
        }
        anchors
    }

    /// Whether an entry holds `root`.
    pub fn holds(&self, root: &(u32, Digest)) -> bool {
        self.held.contains_key(root)
    }

    /// Whether the list is as long as it may be: `most` entries and [`ROOTS`] roots in all. The last [`ANCHORS`]
    /// entries always fit, however many roots they hold.
    pub fn fits(&self, most: usize) -> bool {
        self.list.len() <= ANCHORS || self.list.len() <= most && self.roots <= ROOTS
    }

    /// Lets go of the oldest entries until the list fits, and returns them, the oldest first.
    pub fn cut(&mut self, most: usize) -> Vec<Roots> {
        let mut gone = vec![];
        while !self.fits(most) {
            gone.extend(self.pop_front());
        }
        gone
    }

    /// Puts the roots of the newest entry in.
    pub fn push_back(&mut self, roots: Roots) {
        self.counts(&roots);
        self.list.push_back(roots);
    }

    /// Puts back the oldest entry.
    pub fn push_front(&mut self, roots: Roots) {
        self.counts(&roots);
        self.list.push_front(roots);
    }

    /// Takes the newest entry out.
    pub fn pop_back(&mut self) -> Option<Roots> {
        let roots = self.list.pop_back()?;
        self.forgets(&roots);
        Some(roots)
    }

    /// Takes the oldest entry out.
    pub fn pop_front(&mut self) -> Option<Roots> {
        let roots = self.list.pop_front()?;
        self.forgets(&roots);
        Some(roots)
    }

    fn counts(&mut self, roots: &Roots) {
        self.roots += roots.len();
        for root in roots {
            *self.held.entry(*root).or_default() += 1;
        }
    }

    fn forgets(&mut self, roots: &Roots) {
        self.roots -= roots.len();
        for root in roots {
            if self.held.get(root) == Some(&1) {
                self.held.remove(root);
            } else if let Some(count) = self.held.get_mut(root) {
                *count -= 1;
            }
        }
    }
}
