//! The packing of `GF(2^320)`: one packing of `GF(2^64)` per coordinate.
//!
//! A product is fifteen unreduced coordinate products (Karatsuba over five limbs), the fold by `y^5 = y^2 + 1`,
//! then five reductions.

use core::array;
use core::iter::{Product, Sum};
use core::ops::{Add, AddAssign, Mul, MulAssign, Neg, Sub, SubAssign};

use p3_field::{
    Algebra, BasedVectorSpace, PackedFieldExtension, PackedValue, Powers, PrimeCharacteristicRing,
};
use rand::Rng;
use rand::distr::{Distribution, StandardUniform};

use super::gf64::{Reg, WIDTH_64};
use super::poly64::PackedPoly64;
use crate::clmul::wide::{Lanes64, Wide};
use crate::{Gf2, Poly64, Poly320, Poly320Unreduced};

const DEGREE: usize = 5;

/// The product in `K[y] / (y^5 + y^2 + 1)` from any coordinate multiply: fifteen products, folded, unreduced.
#[inline(always)]
pub fn quintic_mul<L: Copy, W: Copy>(
    a: [L; 5],
    b: [L; 5],
    add: impl Fn(L, L) -> L,
    mul: impl Fn(L, L) -> W,
    xor: impl Fn(W, W) -> W,
) -> [W; 5] {
    let c: [W; 5] = array::from_fn(|i| mul(a[i], b[i]));
    // `a_i b_j + a_j b_i`, from one product per pair of limbs.
    let d = |i: usize, j: usize| xor(xor(mul(add(a[i], a[j]), add(b[i], b[j])), c[i]), c[j]);
    let p = [
        c[0],
        d(0, 1),
        xor(d(0, 2), c[1]),
        xor(d(0, 3), d(1, 2)),
        xor(xor(d(0, 4), d(1, 3)), c[2]),
        xor(d(1, 4), d(2, 3)),
        xor(d(2, 4), c[3]),
        d(3, 4),
        c[4],
    ];
    quintic_fold(p, xor)
}

/// Fold the nine coefficients of a product by `y^5 = y^2 + 1`.
#[inline(always)]
pub fn quintic_fold<W: Copy>(p: [W; 9], xor: impl Fn(W, W) -> W) -> [W; 5] {
    let p58 = xor(p[5], p[8]);
    [
        xor(p[0], p58),
        xor(p[1], p[6]),
        xor(xor(p[2], p[7]), p58),
        xor(xor(p[3], p[6]), p[8]),
        xor(p[4], p[7]),
    ]
}

/// Several elements of `GF(2^320)`, as one packing of `GF(2^64)` per coordinate.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(transparent)]
#[must_use]
pub struct PackedPoly320([PackedPoly64; DEGREE]);

/// Lane-wise products whose coordinate reductions remain deferred.
#[derive(Clone, Copy, Debug)]
#[must_use]
pub struct PackedPoly320Unreduced([Wide<Reg>; DEGREE]);

impl Default for PackedPoly320Unreduced {
    fn default() -> Self {
        Self([Wide::zero(); DEGREE])
    }
}

impl Add for PackedPoly320Unreduced {
    type Output = Self;

    #[inline]
    fn add(self, rhs: Self) -> Self {
        Self(array::from_fn(|i| self.0[i].xor(rhs.0[i])))
    }
}

impl AddAssign for PackedPoly320Unreduced {
    #[inline]
    fn add_assign(&mut self, rhs: Self) {
        *self = *self + rhs;
    }
}

impl PackedPoly320Unreduced {
    /// Reduce each lane.
    #[inline]
    pub fn reduce(self) -> PackedPoly320 {
        PackedPoly320::reduce(self.0)
    }

    /// Sum every lane without reducing.
    #[inline]
    pub fn sum_lanes(self) -> Poly320Unreduced {
        let coordinates: [u128; DEGREE] = self.0.map(|sum| {
            let both = sum.even.xor(sum.odd);
            // SAFETY: a register is WIDTH_64/2 unrestricted 128-bit polynomial lanes.
            let lanes: [u128; WIDTH_64 / 2] = unsafe { core::mem::transmute(both) };
            lanes.into_iter().fold(0, |sum, lane| sum ^ lane)
        });
        Poly320Unreduced::from_folded(coordinates)
    }
}

impl PackedPoly320 {
    /// Multiply each lane without reducing its coordinates.
    #[inline]
    pub fn mul_unreduced(self, rhs: Self) -> PackedPoly320Unreduced {
        PackedPoly320Unreduced(mul_wide(self.to_vectors(), rhs.to_vectors()))
    }

    /// Multiply each lane by its coefficient-field weight without reducing.
    #[inline]
    pub fn mul_base_unreduced(self, rhs: PackedPoly64) -> PackedPoly320Unreduced {
        let k = rhs.to_vector();
        PackedPoly320Unreduced(self.to_vectors().map(|x| Wide::mul(x, k)))
    }

    #[inline(always)]
    fn to_vectors(self) -> [Reg; DEGREE] {
        self.0.map(PackedPoly64::to_vector)
    }

    #[inline(always)]
    fn reduce(wide: [Wide<Reg>; DEGREE]) -> Self {
        Self(wide.map(|w| PackedPoly64::from_vector(w.reduce())))
    }

    #[inline]
    const fn embed(value: PackedPoly64) -> Self {
        let z = PackedPoly64::ZERO;
        Self([value, z, z, z, z])
    }
}

/// The unreduced, folded product of two registers of elements.
#[inline(always)]
fn mul_wide(a: [Reg; DEGREE], b: [Reg; DEGREE]) -> [Wide<Reg>; DEGREE] {
    quintic_mul(a, b, Lanes64::xor, Wide::mul, Wide::xor)
}

/// The unreduced square: `[s0 + s4, s3, s1 + s4, s3 + s4, s2]`.
#[inline(always)]
fn square_wide(a: [Reg; DEGREE]) -> [Wide<Reg>; DEGREE] {
    let [s0, s1, s2, s3, s4] = a.map(|x| Wide::mul(x, x));
    [s0.xor(s4), s3, s1.xor(s4), s3.xor(s4), s2]
}

impl From<Poly320> for PackedPoly320 {
    #[inline]
    fn from(value: Poly320) -> Self {
        Self(value.coefficients().map(PackedPoly64::from))
    }
}

impl From<PackedPoly64> for PackedPoly320 {
    #[inline]
    fn from(value: PackedPoly64) -> Self {
        Self::embed(value)
    }
}

impl From<Poly64> for PackedPoly320 {
    #[inline]
    fn from(value: Poly64) -> Self {
        Self::embed(PackedPoly64::from(value))
    }
}

impl From<Gf2> for PackedPoly320 {
    #[inline]
    fn from(value: Gf2) -> Self {
        Self::embed(PackedPoly64::from(value))
    }
}

impl Distribution<PackedPoly320> for StandardUniform {
    #[inline]
    fn sample<R: Rng + ?Sized>(&self, rng: &mut R) -> PackedPoly320 {
        PackedPoly320(array::from_fn(|_| self.sample(rng)))
    }
}

impl Add for PackedPoly320 {
    type Output = Self;

    #[inline]
    fn add(self, rhs: Self) -> Self {
        Self(array::from_fn(|i| self.0[i] + rhs.0[i]))
    }
}

impl Sub for PackedPoly320 {
    type Output = Self;

    #[inline]
    #[allow(clippy::suspicious_arithmetic_impl)]
    fn sub(self, rhs: Self) -> Self {
        self + rhs
    }
}

impl Neg for PackedPoly320 {
    type Output = Self;

    #[inline]
    fn neg(self) -> Self {
        self
    }
}

impl Mul for PackedPoly320 {
    type Output = Self;

    #[inline]
    fn mul(self, rhs: Self) -> Self {
        Self::reduce(mul_wide(self.to_vectors(), rhs.to_vectors()))
    }
}

impl Mul<PackedPoly64> for PackedPoly320 {
    type Output = Self;

    #[inline]
    fn mul(self, rhs: PackedPoly64) -> Self {
        self.mul_base_unreduced(rhs).reduce()
    }
}

macro_rules! impl_mixed_ops {
    ($($rhs:ty),*) => {$(
        impl Add<$rhs> for PackedPoly320 {
            type Output = Self;

            #[inline]
            fn add(self, rhs: $rhs) -> Self {
                self + Self::from(rhs)
            }
        }

        impl AddAssign<$rhs> for PackedPoly320 {
            #[inline]
            fn add_assign(&mut self, rhs: $rhs) {
                *self = *self + rhs;
            }
        }

        impl Sub<$rhs> for PackedPoly320 {
            type Output = Self;

            #[inline]
            fn sub(self, rhs: $rhs) -> Self {
                self - Self::from(rhs)
            }
        }

        impl SubAssign<$rhs> for PackedPoly320 {
            #[inline]
            fn sub_assign(&mut self, rhs: $rhs) {
                *self = *self - rhs;
            }
        }

        impl MulAssign<$rhs> for PackedPoly320 {
            #[inline]
            fn mul_assign(&mut self, rhs: $rhs) {
                *self = *self * rhs;
            }
        }
    )*};
}

impl_mixed_ops!(Poly320, PackedPoly64, Poly64, Gf2);

impl AddAssign for PackedPoly320 {
    #[inline]
    fn add_assign(&mut self, rhs: Self) {
        *self = *self + rhs;
    }
}

impl SubAssign for PackedPoly320 {
    #[inline]
    fn sub_assign(&mut self, rhs: Self) {
        *self = *self - rhs;
    }
}

impl MulAssign for PackedPoly320 {
    #[inline]
    fn mul_assign(&mut self, rhs: Self) {
        *self = *self * rhs;
    }
}

impl Mul<Poly320> for PackedPoly320 {
    type Output = Self;

    #[inline]
    fn mul(self, rhs: Poly320) -> Self {
        self * Self::from(rhs)
    }
}

impl Mul<Poly64> for PackedPoly320 {
    type Output = Self;

    #[inline]
    fn mul(self, rhs: Poly64) -> Self {
        self * PackedPoly64::from(rhs)
    }
}

impl Mul<Gf2> for PackedPoly320 {
    type Output = Self;

    #[inline]
    fn mul(self, rhs: Gf2) -> Self {
        self * PackedPoly64::from(rhs)
    }
}

impl Sum for PackedPoly320 {
    #[inline]
    fn sum<I: Iterator<Item = Self>>(iter: I) -> Self {
        iter.fold(Self::ZERO, |a, b| a + b)
    }
}

impl Product for PackedPoly320 {
    #[inline]
    fn product<I: Iterator<Item = Self>>(iter: I) -> Self {
        iter.fold(Self::ONE, |a, b| a * b)
    }
}

impl PrimeCharacteristicRing for PackedPoly320 {
    type PrimeSubfield = Gf2;

    const ZERO: Self = Self::embed(PackedPoly64::ZERO);
    const ONE: Self = Self::embed(PackedPoly64::ONE);
    const TWO: Self = Self::embed(PackedPoly64::ZERO);
    const NEG_ONE: Self = Self::embed(PackedPoly64::ONE);

    #[inline]
    fn from_prime_subfield(f: Self::PrimeSubfield) -> Self {
        Self::embed(PackedPoly64::from_prime_subfield(f))
    }

    #[inline]
    fn double(&self) -> Self {
        Self::ZERO
    }

    #[inline]
    fn square(&self) -> Self {
        Self::reduce(square_wide(self.to_vectors()))
    }

    #[inline]
    fn bool_check(&self) -> Self {
        self.square() + *self
    }

    /// Reduction is linear, so the whole sum reduces its coordinates once.
    #[inline]
    fn dot_product<const N: usize>(u: &[Self; N], v: &[Self; N]) -> Self {
        let sum = u.iter().zip(v).fold([Wide::zero(); DEGREE], |sum, (a, b)| {
            let product = mul_wide(a.to_vectors(), b.to_vectors());
            array::from_fn(|i| sum[i].xor(product[i]))
        });
        Self::reduce(sum)
    }
}

impl Algebra<Gf2> for PackedPoly320 {}

impl Algebra<Poly64> for PackedPoly320 {}

impl Algebra<Poly320> for PackedPoly320 {}

impl Algebra<PackedPoly64> for PackedPoly320 {}

impl BasedVectorSpace<PackedPoly64> for PackedPoly320 {
    const DIMENSION: usize = DEGREE;

    #[inline]
    fn as_basis_coefficients_slice(&self) -> &[PackedPoly64] {
        &self.0
    }

    #[inline]
    fn from_basis_coefficients_fn<F: FnMut(usize) -> PackedPoly64>(f: F) -> Self {
        Self(array::from_fn(f))
    }

    #[inline]
    fn from_basis_coefficients_iter<I: ExactSizeIterator<Item = PackedPoly64>>(
        iter: I,
    ) -> Option<Self> {
        (iter.len() == DEGREE).then(|| {
            let mut coordinates = [PackedPoly64::ZERO; DEGREE];
            for (slot, value) in coordinates.iter_mut().zip(iter) {
                *slot = value;
            }
            Self(coordinates)
        })
    }
}

impl PackedFieldExtension<Poly64, Poly320> for PackedPoly320 {
    #[inline]
    fn from_ext_fn(f: impl Fn(usize) -> Poly320) -> Self {
        // One call per lane: the closure is often a fold or a product.
        let rows: [Poly320; WIDTH_64] = array::from_fn(f);
        Self(array::from_fn(|d| {
            PackedPoly64::from_fn(|lane| rows[lane].coefficients()[d])
        }))
    }

    #[inline]
    fn extract(&self, lane: usize) -> Poly320 {
        Poly320::new(self.0.map(|c| c.as_slice()[lane]))
    }

    #[inline]
    fn add_assign_lane(&mut self, lane: usize, value: Poly320) {
        for (coordinate, v) in self.0.iter_mut().zip(value.coefficients()) {
            coordinate.as_slice_mut()[lane] += v;
        }
    }

    #[inline]
    fn packed_ext_powers(base: Poly320) -> Powers<Self> {
        let powers = base.powers().collect_n(WIDTH_64 + 1);
        Powers {
            base: Self::from(powers[WIDTH_64]),
            current: Self::from_ext_slice(&powers[..WIDTH_64]),
        }
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use rand::rngs::SmallRng;
    use rand::{RngExt, SeedableRng};

    use super::*;

    fn lane(p: PackedPoly320, l: usize) -> Poly320 {
        PackedFieldExtension::<Poly64, Poly320>::extract(&p, l)
    }

    #[test]
    fn every_lane_matches_the_scalar_field() {
        let mut rng = SmallRng::seed_from_u64(1);
        for _ in 0..200 {
            let x: Vec<Poly320> = (0..WIDTH_64).map(|_| rng.random()).collect();
            let y: Vec<Poly320> = (0..WIDTH_64).map(|_| rng.random()).collect();
            let k: Vec<Poly64> = (0..WIDTH_64).map(|_| rng.random()).collect();
            let (px, py) = (
                PackedPoly320::from_ext_slice(&x),
                PackedPoly320::from_ext_slice(&y),
            );
            let pk = PackedPoly64::from_fn(|l| k[l]);
            for l in 0..WIDTH_64 {
                assert_eq!(lane(px * py, l), x[l] * y[l]);
                assert_eq!(lane(px.square(), l), x[l].square());
                assert_eq!(lane(px * pk, l), x[l] * k[l]);
                assert_eq!(lane(px + py, l), x[l] + y[l]);
            }
            let dot = PackedPoly320::dot_product(&[px, py], &[py, px]);
            assert_eq!(dot, PackedPoly320::ZERO);
            let total: Poly320 = (0..WIDTH_64).map(|l| x[l] * y[l]).sum();
            assert_eq!(px.mul_unreduced(py).sum_lanes().reduce(), total);
        }
    }
}
