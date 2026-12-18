//! The weights of a hidden opening's claims after the first fold (`crate::parameters::hidden`): a sum of families,
//! each a tensor in the bits of its own index past an offset and cut at its length, and single entries.
//!
//! The rounds' sumchecks bind the low bits of the position. A fold of `k` takes a family whose offset is a multiple
//! of `2^k` to a family again, offset and length divided by `2^k`, times the low factors at the challenges; the
//! last group, cut short by the length, leaves one entry. An entry at `p` goes to `p >> k`, times `eq` of its low
//! bits at the challenges. So the verifier carries every claim's weight to the last word, where it reads it whole.

use alloc::vec::Vec;

use p3_field::{ExtensionField, Field};

use crate::domain::WhirQueryPoint;

/// A tensor in the bits of an index, its lowest bit first.
#[derive(Clone, Debug)]
pub enum Tensor<EF> {
    /// `eq(x, p)`: the out-of-domain answers'.
    Eq(Vec<EF>),
    /// `prod p_j^(x_j)`: a codeword's value at a point of its domain.
    Powers(Vec<EF>),
}

impl<EF: Field> Tensor<EF> {
    /// The factor of bit `j` when it is `bit`.
    fn factor(&self, j: usize, bit: bool) -> EF {
        match self {
            Self::Eq(p) if bit => p[j],
            Self::Eq(p) => EF::ONE - p[j],
            Self::Powers(p) if bit => p[j],
            Self::Powers(_) => EF::ONE,
        }
    }

    /// The bits the tensor is over.
    const fn bits(&self) -> usize {
        match self {
            Self::Eq(p) | Self::Powers(p) => p.len(),
        }
    }

    /// The weight at `x`.
    pub fn at(&self, x: usize) -> EF {
        self.low(self.bits(), x)
    }

    /// The factors of the first `k` bits of `x`.
    fn low(&self, k: usize, x: usize) -> EF {
        (0..k).map(|j| self.factor(j, x >> j & 1 == 1)).product()
    }

    /// The weights of the first `len` indices, built a bit at a time from the lowest.
    pub fn table(&self, len: usize) -> Vec<EF> {
        let mut table = alloc::vec![EF::ONE];
        for j in 0..self.bits() {
            if table.len() >= len {
                // Past `len` the higher bits are zero, so they only scale by their factor at zero.
                let zero = self.factor(j, false);
                table.iter_mut().for_each(|weight| *weight *= zero);
                continue;
            }
            let (zero, one) = (self.factor(j, false), self.factor(j, true));
            let high: Vec<EF> = table.iter().map(|&weight| weight * one).collect();
            table.iter_mut().for_each(|weight| *weight *= zero);
            table.extend(high);
        }
        table.truncate(len);
        table
    }

    /// The tensor on the bits past the first `k`.
    fn high(&self, k: usize) -> Self {
        match self {
            Self::Eq(p) => Self::Eq(p[k..].to_vec()),
            Self::Powers(p) => Self::Powers(p[k..].to_vec()),
        }
    }
}

/// One family: `scale` times the tensor at `position - offset`, for positions below `offset + len`.
#[derive(Clone, Debug)]
struct Family<EF> {
    tensor: Tensor<EF>,
    offset: usize,
    len: usize,
    scale: EF,
}

/// The verifier's account of the claims' weight on the current word.
#[derive(Clone, Debug, Default)]
pub struct Weights<EF> {
    families: Vec<Family<EF>>,
    /// Single entries, `(position, weight)`.
    entries: Vec<(usize, EF)>,
}

impl<EF: Field> Weights<EF> {
    /// Add `scale` times the tensor on the `len` positions from `offset`.
    pub fn family(&mut self, tensor: Tensor<EF>, offset: usize, len: usize, scale: EF) {
        self.families.push(Family {
            tensor,
            offset,
            len,
            scale,
        });
    }

    /// Add one entry.
    pub fn entry(&mut self, position: usize, weight: EF) {
        self.entries.push((position, weight));
    }

    /// The word is placed `offset` into the next one.
    pub fn shift(&mut self, offset: usize) {
        for family in &mut self.families {
            family.offset += offset;
        }
        for (position, _) in &mut self.entries {
            *position += offset;
        }
    }

    /// Every weight times `scale`.
    pub fn scale(&mut self, scale: EF) {
        for family in &mut self.families {
            family.scale *= scale;
        }
        for (_, weight) in &mut self.entries {
            *weight *= scale;
        }
    }

    /// The weights on the word a fold of the low `gamma.len()` bits at `gamma` leaves.
    ///
    /// # Panics
    ///
    /// A family's offset is not a multiple of the fold: the layout's seeds make every offset one.
    pub fn fold(&mut self, gamma: &[EF]) {
        let k = gamma.len();
        let low = (1 << k) - 1;
        let eq = |x: usize| -> EF {
            (gamma.iter().enumerate())
                .map(|(j, &g)| if x >> j & 1 == 1 { g } else { EF::ONE - g })
                .product()
        };
        for (position, weight) in &mut self.entries {
            *weight *= eq(*position & low);
            *position >>= k;
        }
        let mut cut = Vec::new();
        for family in &mut self.families {
            assert_eq!(
                family.offset & low,
                0,
                "a family's offset is a multiple of the fold"
            );
            let (whole, rest) = (family.len >> k, family.len & low);
            if rest > 0 {
                let partial: EF = (0..rest)
                    .map(|x| eq(x) * family.tensor.at(whole << k | x))
                    .sum();
                cut.push(((family.offset >> k) + whole, family.scale * partial));
            }
            family.offset >>= k;
            family.len = whole;
            // A family with a whole group has bits for the fold to take.
            if whole > 0 {
                let factor: EF = (0..1 << k).map(|x| eq(x) * family.tensor.low(k, x)).sum();
                family.tensor = family.tensor.high(k);
                family.scale *= factor;
            }
        }
        self.families.retain(|family| family.len > 0);
        self.entries.extend(cut);
    }

    /// The weights on the word of `len` positions, read whole; `None` if any lies past it, which no honest
    /// schedule puts there and which, dropped, would lose a claim.
    pub fn table(&self, len: usize) -> Option<Vec<EF>> {
        let mut table = alloc::vec![EF::ZERO; len];
        for family in &self.families {
            let weights = family.tensor.table(family.len);
            let slots = table.get_mut(family.offset..family.offset.checked_add(family.len)?)?;
            if weights.len() != slots.len() {
                return None;
            }
            for (slot, weight) in slots.iter_mut().zip(weights) {
                *slot += family.scale * weight;
            }
        }
        for &(position, weight) in &self.entries {
            *table.get_mut(position)? += weight;
        }
        Some(table)
    }
}

/// The weight of a domain point on a word of `vars` variables, its lowest bit first.
pub(crate) fn query_tensor<F: Field, EF: ExtensionField<F>>(
    point: WhirQueryPoint<F>,
    vars: usize,
) -> Tensor<EF> {
    match point {
        WhirQueryPoint::Univariate(var) => {
            let mut square = EF::from(var);
            Tensor::Powers(
                (0..vars)
                    .map(|_| {
                        let power = square;
                        square = square.square();
                        power
                    })
                    .collect(),
            )
        }
        WhirQueryPoint::Multilinear(point) => Tensor::Powers(
            point
                .as_slice()
                .iter()
                .rev()
                .map(|&x| EF::from(x))
                .collect(),
        ),
    }
}
