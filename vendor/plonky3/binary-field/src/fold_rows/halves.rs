//! The fold by each stripe byte's halves: no table is read at a place the witness says.

use alloc::vec;
use alloc::vec::Vec;

use p3_field::PrimeCharacteristicRing;
use p3_maybe_rayon::prelude::*;

use super::Stripes;
use crate::Poly320;
use crate::byteslice::{BLOCK, Halves, OUT_BYTES, values};

/// Groups of 64 positions a task takes at most: their sums, 80 kB, stay in a core's own cache while it goes over the
/// stripes.
const CHUNK: usize = 32;

/// The fold with each task owning some groups of the output and walking every stripe.
pub(crate) fn fold(stripes: &Stripes<'_>, groups: usize, eq_outer: &[Poly320]) -> Vec<Poly320> {
    let maps: Vec<Halves<OUT_BYTES>> = eq_outer
        .as_chunks()
        .0
        .iter()
        .map(Halves::weighted)
        .collect();
    let mut out = vec![Poly320::ZERO; stripes.positions()];
    let chunk = (groups.div_ceil(4 * current_num_threads())).clamp(1, CHUNK);
    (out.as_chunks_mut::<BLOCK>().0[..groups])
        .par_chunks_mut(chunk)
        .enumerate()
        .for_each(|(c, part)| {
            let mut sums = vec![[[0; BLOCK]; OUT_BYTES]; part.len()];
            for (s, map) in maps.iter().enumerate() {
                for (i, sums) in sums.iter_mut().enumerate() {
                    map.add(&stripes.bytes(s, c * chunk + i), sums);
                }
            }
            for (out, sums) in part.iter_mut().zip(&sums) {
                *out = values(sums);
            }
        });
    out
}
