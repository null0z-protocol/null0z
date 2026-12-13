//! The fold by one 256-entry sum table per stripe: the reference.

use alloc::vec;
use alloc::vec::Vec;

use p3_field::Field;
use p3_maybe_rayon::prelude::*;

use super::Stripes;
use crate::byteslice::subset_sums;

/// The fold, enough stripes per task to amortize each stripe's table.
pub(crate) fn fold_tables<F: Field>(stripes: Stripes<'_>, groups: usize, eq_outer: &[F]) -> Vec<F> {
    let k = stripes.positions();
    // A large output is split by its positions, one copy in all: split by rows, each task held a whole output of
    // its own, tens of gigabytes when a merge's rows run to millions of positions.
    if k * core::mem::size_of::<F>() > LARGE {
        return fold_by_positions(&stripes, groups, eq_outer);
    }
    let per_task = (stripes.len() / 256).max(1);
    let tasks = stripes.len().div_ceil(per_task);
    let (weights, _) = eq_outer.as_chunks::<8>();
    (0..tasks).into_par_iter().par_fold_reduce(
        || vec![F::ZERO; k],
        |mut acc, task| {
            let first = task * per_task;
            for (s, w) in weights
                .iter()
                .enumerate()
                .take(stripes.len())
                .skip(first)
                .take(per_task)
            {
                let table = subset_sums(w);
                for (g, acc) in acc
                    .as_chunks_mut::<64>()
                    .0
                    .iter_mut()
                    .take(groups)
                    .enumerate()
                {
                    for (acc, byte) in acc.iter_mut().zip(stripes.bytes(s, g)) {
                        *acc += table[usize::from(byte)];
                    }
                }
            }
            acc
        },
        |mut x, y| {
            x.iter_mut().zip(&y).for_each(|(x, &y)| *x += y);
            x
        },
    )
}

/// The output size, in bytes, above which the fold is split by positions rather than by rows.
const LARGE: usize = 1 << 26;

/// Groups of 64 positions a task of the split by positions takes: each stripe's table, 256 additions, is made
/// once a task and serves its 64 × `CHUNK` positions.
const CHUNK: usize = 32;

/// The fold with each task owning `CHUNK` groups of the output and walking every stripe.
pub(crate) fn fold_by_positions<F: Field>(
    stripes: &Stripes<'_>,
    groups: usize,
    eq_outer: &[F],
) -> Vec<F> {
    let mut out = vec![F::ZERO; stripes.positions()];
    let (weights, _) = eq_outer.as_chunks::<8>();
    let (chunks, _) = out.as_chunks_mut::<64>();
    chunks[..groups]
        .par_chunks_mut(CHUNK)
        .enumerate()
        .for_each(|(c, part)| {
            for (s, w) in weights.iter().enumerate().take(stripes.len()) {
                let table = subset_sums(w);
                for (i, acc) in part.iter_mut().enumerate() {
                    for (acc, byte) in acc.iter_mut().zip(stripes.bytes(s, c * CHUNK + i)) {
                        *acc += table[usize::from(byte)];
                    }
                }
            }
        });
    out
}
