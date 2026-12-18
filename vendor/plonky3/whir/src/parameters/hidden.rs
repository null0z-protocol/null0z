//! Where the parts of a hidden opening's later oracles lie (eprint 2026/391, Construction 9.9 with Construction
//! 6.4's masks).
//!
//! Oracle `u_i`, `i >= 1`, holds a vector the fold binds from below, `2^k` rows deep (`k` its own fold): row `b`'s
//! coefficients `0 .. r - 2` are its seed, `r - 2` and `r - 1` the round's mask `s_0(b)` and `s_1(b)`, and from `r`
//! up the message, so message entry `x` lies at `2^k r + x`. The message is the folded word of the oracle before,
//! whole, then one pad entry that the out-of-domain answers take a scalar of. Every claim's weight is a sum of
//! families, each a tensor in its own index past an offset; a fold of `k` keeps a family a tensor when its offset
//! is a multiple of `2^k`, so `r` is a multiple of `2^k` for every fold after the oracle's own.

use alloc::vec::Vec;

/// The seeds of a hidden opening's later oracles.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hidden {
    /// `r` for each later oracle in order: coefficients a row before its message, the mask's two among them.
    pub seeds: Vec<usize>,
}

/// One later oracle's layout.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Oracle {
    /// The variables its own fold binds.
    pub fold: usize,
    /// Seed coefficients a row, the mask's two last among them.
    pub seed: usize,
    /// Entries of the folded word it carries as its message.
    pub message: usize,
}

impl Hidden {
    /// The later oracles, the first one's message `first` entries long, each folded by `folds` in turn.
    #[must_use]
    pub fn oracles(&self, first: usize, folds: &[usize]) -> Vec<Oracle> {
        let mut message = first;
        (self.seeds.iter().zip(folds))
            .map(|(&seed, &fold)| {
                let oracle = Oracle {
                    fold,
                    seed,
                    message,
                };
                message = oracle.folded();
                oracle
            })
            .collect()
    }
}

impl Oracle {
    /// Where the message begins: past every row's seed.
    #[must_use]
    pub const fn offset(&self) -> usize {
        self.seed << self.fold
    }

    /// The pad's place, the entry after the message.
    #[must_use]
    pub const fn pad(&self) -> usize {
        self.offset() + self.message
    }

    /// Entries the vector has.
    #[must_use]
    pub const fn entries(&self) -> usize {
        self.pad() + 1
    }

    /// Variables of the cube that holds it.
    #[must_use]
    pub const fn vars(&self) -> usize {
        self.entries().next_power_of_two().ilog2() as usize
    }

    /// Entries its fold leaves: one a row coefficient that holds anything.
    #[must_use]
    pub const fn folded(&self) -> usize {
        self.entries().div_ceil(1 << self.fold)
    }

    /// The first of the mask's two coefficients in a row: `s_0(b)`, then `s_1(b)`.
    #[must_use]
    pub const fn mask(&self) -> usize {
        self.seed - 2
    }
}
