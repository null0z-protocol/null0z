//! Each row's own path from the one proof an opening's rows share (the coin's `docs/recursion.md`, "The
//! opening on a real proof").
//!
//! A proof carries a round's rows under one pruned proof: the siblings no row's path can work out, level by
//! level from the leaves, by rising place. The circuit checks a path a row, so who merges works the shared
//! nodes out and deals every row its siblings.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use p3_keccak::KeccakF;
use p3_symmetric::{CryptographicHasher, PaddingFreeSponge};

use super::merkle::DIGEST;

/// The path of each row, its siblings from the leaf up, in a tree of `depth` levels: each row is its place
/// and its lanes, and `shared` the proof's siblings. `None` when the siblings are not as many as the rows
/// need.
#[must_use]
pub fn restore(
    depth: usize,
    rows: &[(usize, Vec<u64>)],
    shared: &[[u64; DIGEST]],
) -> Option<Vec<Vec<[u64; DIGEST]>>> {
    let sponge = PaddingFreeSponge::<KeccakF, 25, 17, DIGEST>::new(KeccakF {});
    let hash = |lanes: &mut dyn Iterator<Item = u64>| -> [u64; DIGEST] { sponge.hash_iter(lanes) };
    let mut level: BTreeMap<usize, [u64; DIGEST]> = rows
        .iter()
        .map(|(place, row)| (*place, hash(&mut row.iter().copied())))
        .collect();
    let (mut levels, mut shared) = (Vec::new(), shared.iter());
    for _ in 0..depth {
        let (mut all, mut above) = (level.clone(), BTreeMap::new());
        for (&place, &node) in &level {
            let beside = match level.get(&(place ^ 1)) {
                Some(&beside) => beside,
                None => *all.entry(place ^ 1).or_insert(*shared.next()?),
            };
            let [left, right] = if place & 1 == 0 {
                [node, beside]
            } else {
                [beside, node]
            };
            above
                .entry(place >> 1)
                .or_insert_with(|| hash(&mut left.into_iter().chain(right)));
        }
        levels.push(all);
        level = above;
    }
    let path = |place: usize| {
        (0..depth)
            .map(|up| levels[up][&(place >> up ^ 1)])
            .collect()
    };
    shared
        .next()
        .is_none()
        .then(|| rows.iter().map(|&(place, _)| path(place)).collect())
}
