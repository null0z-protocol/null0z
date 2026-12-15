//! `GF(2^320)` as the quintic extension `y^5 + y^2 + 1` of the 64-bit polynomial-basis field.
//!
//! The coin's 256-bit prototype: a challenge field wide enough for 256 proven bits. The quintic is irreducible over
//! `GF(2)`, and stays irreducible over `GF(2^64)` because 5 does not divide 64. Portable only (no packed registers).

use alloc::vec::Vec;
use core::fmt::{self, Debug, Display, Formatter};
use core::iter::{Product, Sum};
use core::ops::{Add, AddAssign, Div, DivAssign, Mul, MulAssign, Neg, Sub, SubAssign};

use num_bigint::BigUint;
use p3_field::extension::HasFrobenius;
use p3_field::op_assign_macros::{
    impl_add_assign, impl_add_base_field, impl_div_methods, impl_mul_methods, impl_sub_assign,
    impl_sub_base_field, ring_sum,
};
use p3_field::{
    Algebra, AlgebraIdentity, BasedVectorSpace, ExtensionField, Field, Packable,
    PrimeCharacteristicRing, RawDataSerializable,
};
use rand::Rng;
use rand::distr::{Distribution, StandardUniform};
use serde::{Deserialize, Serialize};

use crate::clmul::{raw_product_64, reduce_64};
use crate::gf2::characteristic_two_methods;
use crate::{Gf2, Poly64};

const DEGREE: usize = 5;

/// `GF(2^320)`, as five coordinates over `GF(2^64)` in the basis `1, y, y^2, y^3, y^4`, with `y^5 = y^2 + 1`.
#[derive(Copy, Clone, Default, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
#[repr(transparent)]
#[must_use]
pub struct Poly320([Poly64; DEGREE]);

impl Poly320 {
    /// The number of bits of an element.
    pub const BITS: usize = DEGREE * 64;

    /// The element with the given coordinates.
    #[inline]
    pub const fn new(coefficients: [Poly64; DEGREE]) -> Self {
        Self(coefficients)
    }

    /// Replace coordinate `i`.
    #[inline]
    pub const fn set_coefficient(&mut self, i: usize, value: Poly64) {
        self.0[i] = value;
    }

    /// The coordinates of this element.
    #[inline]
    pub const fn coefficients(self) -> [Poly64; DEGREE] {
        self.0
    }

    /// Multiply four independent pairs, in order.
    #[inline]
    pub fn mul4(a: [Self; 4], b: [Self; 4]) -> [Self; 4] {
        core::array::from_fn(|i| a[i] * b[i])
    }

    const fn embed(value: Poly64) -> Self {
        Self([
            value,
            Poly64::ZERO,
            Poly64::ZERO,
            Poly64::ZERO,
            Poly64::ZERO,
        ])
    }

    fn limbs(&self) -> [u64; DEGREE] {
        self.0.map(|c| c.to_bits())
    }

    fn from_limbs(limbs: [u64; DEGREE]) -> Self {
        Self(limbs.map(Poly64::new))
    }

    /// Fold degrees 5 to 8 of an unreduced product down with `y^5 = y^2 + 1`, then reduce each coordinate once.
    fn fold(p: [u128; 9]) -> Self {
        Self::from_limbs([
            reduce_64(p[0] ^ p[5] ^ p[8]),
            reduce_64(p[1] ^ p[6]),
            reduce_64(p[2] ^ p[5] ^ p[7] ^ p[8]),
            reduce_64(p[3] ^ p[6] ^ p[8]),
            reduce_64(p[4] ^ p[7]),
        ])
    }

    fn raw_mul(&self, rhs: &Self, p: &mut [u128; 9]) {
        let (a, b) = (self.limbs(), rhs.limbs());
        for i in 0..DEGREE {
            for j in 0..DEGREE {
                p[i + j] ^= raw_product_64(a[i], b[j]);
            }
        }
    }
}

/// A sum of products whose reductions are postponed until [`Self::reduce`].
#[derive(Clone, Copy, Debug)]
#[must_use]
pub struct Poly320Unreduced([u128; 9]);

impl Poly320Unreduced {
    /// The empty sum.
    pub const ZERO: Self = Self([0; 9]);

    /// A sum already folded onto the five coordinates, each still unreduced.
    #[inline]
    pub const fn from_folded(c: [u128; 5]) -> Self {
        Self([c[0], c[1], c[2], c[3], c[4], 0, 0, 0, 0])
    }

    /// The field element this sum stands for.
    #[inline]
    pub fn reduce(self) -> Poly320 {
        Poly320::fold(self.0)
    }
}

impl AddAssign for Poly320Unreduced {
    #[inline]
    fn add_assign(&mut self, rhs: Self) {
        for (x, y) in self.0.iter_mut().zip(rhs.0) {
            *x ^= y;
        }
    }
}

impl Poly320 {
    /// The product, not yet reduced.
    #[inline]
    pub fn mul_unreduced(self, rhs: Self) -> Poly320Unreduced {
        let mut p = [0u128; 9];
        self.raw_mul(&rhs, &mut p);
        Poly320Unreduced(p)
    }
}

impl Packable for Poly320 {}

impl Display for Poly320 {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        Debug::fmt(&self.0, f)
    }
}

impl Debug for Poly320 {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        Debug::fmt(&self.0, f)
    }
}

impl Distribution<Poly320> for StandardUniform {
    #[inline]
    fn sample<R: Rng + ?Sized>(&self, rng: &mut R) -> Poly320 {
        Poly320(core::array::from_fn(|_| self.sample(rng)))
    }
}

impl Add for Poly320 {
    type Output = Self;

    #[inline]
    #[allow(clippy::suspicious_arithmetic_impl)]
    fn add(self, rhs: Self) -> Self {
        Self(core::array::from_fn(|i| self.0[i] + rhs.0[i]))
    }
}

impl Sub for Poly320 {
    type Output = Self;

    #[inline]
    #[allow(clippy::suspicious_arithmetic_impl)]
    fn sub(self, rhs: Self) -> Self {
        self + rhs
    }
}

impl Neg for Poly320 {
    type Output = Self;

    #[inline]
    fn neg(self) -> Self {
        self
    }
}

/// Full and base-field `Poly320` multiplications run so far, for sizing a verifier circuit.
#[cfg(feature = "count")]
pub static POLY320_MULS: [core::sync::atomic::AtomicU64; 2] = [
    core::sync::atomic::AtomicU64::new(0),
    core::sync::atomic::AtomicU64::new(0),
];

/// Count one multiplication of kind `k`.
#[inline(always)]
#[allow(unused_variables)]
fn tally(k: usize) {
    #[cfg(feature = "count")]
    POLY320_MULS[k].fetch_add(1, core::sync::atomic::Ordering::Relaxed);
}

impl Mul for Poly320 {
    type Output = Self;

    /// Schoolbook: 25 carryless products, one reduction per coordinate.
    #[inline]
    fn mul(self, rhs: Self) -> Self {
        tally(0);
        let mut p = [0u128; 9];
        self.raw_mul(&rhs, &mut p);
        Self::fold(p)
    }
}

impl Mul<Poly64> for Poly320 {
    type Output = Self;

    #[inline]
    fn mul(self, rhs: Poly64) -> Self {
        tally(1);
        Self(self.0.map(|c| c * rhs))
    }
}

impl Mul<Poly320> for Poly64 {
    type Output = Poly320;

    #[inline]
    fn mul(self, rhs: Poly320) -> Poly320 {
        rhs * self
    }
}

impl PrimeCharacteristicRing for Poly320 {
    type PrimeSubfield = Gf2;

    const ZERO: Self = Self::embed(Poly64::ZERO);
    const ONE: Self = Self::embed(Poly64::ONE);
    const TWO: Self = Self::embed(Poly64::ZERO);
    const NEG_ONE: Self = Self::embed(Poly64::ONE);

    #[inline]
    fn from_prime_subfield(f: Self::PrimeSubfield) -> Self {
        Self::embed(Poly64::from_prime_subfield(f))
    }

    /// Squaring is linear: `y^6 = y^3 + y` and `y^8 = y^3 + y^2 + 1`.
    #[inline]
    fn square(&self) -> Self {
        let [s0, s1, s2, s3, s4] = self.0.map(|c| c.square());
        Self([s0 + s4, s3, s1 + s4, s3 + s4, s2])
    }

    #[inline]
    fn bool_check(&self) -> Self {
        self.square() + *self
    }

    /// Reduction is linear, so the whole sum reduces its coordinates once.
    #[inline]
    fn dot_product<const N: usize>(u: &[Self; N], v: &[Self; N]) -> Self {
        let mut p = [0u128; 9];
        for (a, b) in u.iter().zip(v) {
            a.raw_mul(b, &mut p);
        }
        Self::fold(p)
    }

    characteristic_two_methods!();
}

impl Field for Poly320 {
    type Packing = Self;

    // Prototype: not checked to generate the multiplicative group (that needs the factors of 2^320 - 1).
    const GENERATOR: Self = Self([
        Poly64::new(5),
        Poly64::new(3),
        Poly64::new(1),
        Poly64::ZERO,
        Poly64::ZERO,
    ]);

    /// The product of the four other conjugates, over the norm (which lies in the coefficient field).
    #[inline]
    fn try_inverse(&self) -> Option<Self> {
        let f1 = self.frobenius();
        let f2 = f1.frobenius();
        let f3 = f2.frobenius();
        let f4 = f3.frobenius();
        let conjugates = (f1 * f2) * (f3 * f4);
        let norm = (*self * conjugates).0[0];
        (!norm.is_zero()).then(|| conjugates * norm.inverse())
    }

    #[inline]
    fn try_sqrt(&self) -> Option<Self> {
        let [b0, b1, b2, b3, b4] = self.0;
        let root = |x: Poly64| {
            x.try_sqrt()
                .expect("every element of a binary field is a square")
        };
        let t4 = b3 + b1;
        Some(Self([
            root(b0 + t4),
            root(b2 + t4),
            root(b4),
            root(b1),
            root(t4),
        ]))
    }

    #[inline]
    fn order() -> BigUint {
        BigUint::from(1u8) << Self::BITS
    }

    #[inline]
    fn bits() -> usize {
        Self::BITS
    }

    #[inline]
    fn interpolation_node(i: usize) -> Self {
        Self::embed(Poly64::interpolation_node(i))
    }
}

impl RawDataSerializable for Poly320 {
    const NUM_BYTES: usize = DEGREE * Poly64::NUM_BYTES;

    #[inline]
    fn into_bytes(self) -> impl IntoIterator<Item = u8> {
        self.0.into_iter().flat_map(RawDataSerializable::into_bytes)
    }
}

impl From<Poly64> for Poly320 {
    #[inline]
    fn from(x: Poly64) -> Self {
        Self::embed(x)
    }
}

impl From<Gf2> for Poly320 {
    #[inline]
    fn from(x: Gf2) -> Self {
        Self::from_prime_subfield(x)
    }
}

impl Mul<Gf2> for Poly320 {
    type Output = Self;

    #[inline]
    fn mul(self, rhs: Gf2) -> Self {
        if rhs.is_one() { self } else { Self::ZERO }
    }
}

impl Mul<Poly320> for Gf2 {
    type Output = Poly320;

    #[inline]
    fn mul(self, rhs: Poly320) -> Poly320 {
        rhs * self
    }
}

impl_add_assign!(Poly320);
impl_sub_assign!(Poly320);
impl_mul_methods!(Poly320);
impl_div_methods!(Poly320, Poly320);
impl_div_methods!(Poly320, Poly64);
ring_sum!(Poly320);

impl_add_base_field!(Poly320, Poly64);
impl_sub_base_field!(Poly320, Poly64);
impl_add_base_field!(Poly320, Gf2);
impl_sub_base_field!(Poly320, Gf2);

impl Algebra<Poly64> for Poly320 {}

impl Algebra<Gf2> for Poly320 {}

impl AlgebraIdentity<Poly64> for Poly320 {
    fn algebra_id() -> Vec<u8> {
        b"null0z-binary-quintic-v0:y^5+y^2+1:64:320".to_vec()
    }
}

impl BasedVectorSpace<Poly64> for Poly320 {
    const DIMENSION: usize = DEGREE;

    #[inline]
    fn as_basis_coefficients_slice(&self) -> &[Poly64] {
        &self.0
    }

    #[inline]
    fn from_basis_coefficients_fn<F: FnMut(usize) -> Poly64>(f: F) -> Self {
        Self(core::array::from_fn(f))
    }

    #[inline]
    fn from_basis_coefficients_iter<I: ExactSizeIterator<Item = Poly64>>(iter: I) -> Option<Self> {
        (iter.len() == DEGREE).then(|| {
            let mut coefficients = [Poly64::ZERO; DEGREE];
            for (slot, value) in coefficients.iter_mut().zip(iter) {
                *slot = value;
            }
            Self(coefficients)
        })
    }
}

impl ExtensionField<Poly64> for Poly320 {
    type ExtensionPacking = crate::packed::Poly320Packing;

    #[inline]
    fn is_in_basefield(&self) -> bool {
        self.0[1..].iter().all(|c| c.is_zero())
    }

    #[inline]
    fn as_base(&self) -> Option<Poly64> {
        <Self as ExtensionField<Poly64>>::is_in_basefield(self).then_some(self.0[0])
    }
}

#[cfg(not(any(
    all(
        target_arch = "x86_64",
        target_feature = "vpclmulqdq",
        any(target_feature = "avx2", target_feature = "avx512f")
    ),
    all(
        target_arch = "aarch64",
        target_endian = "little",
        target_feature = "aes"
    )
)))]
// Named by path: where a packed type takes its place (arm64 with PMULL), the names would be unused imports.
impl p3_field::PackedFieldExtension<Poly64, Self> for Poly320 {
    #[inline]
    fn from_ext_fn(f: impl Fn(usize) -> Self) -> Self {
        f(0)
    }

    #[inline]
    fn from_ext_slice(slice: &[Self]) -> Self {
        assert_eq!(slice.len(), 1);
        slice[0]
    }

    #[inline]
    fn extract(&self, lane: usize) -> Self {
        assert_eq!(lane, 0, "lane index out of range");
        *self
    }

    #[inline]
    fn add_assign_lane(&mut self, lane: usize, value: Self) {
        assert_eq!(lane, 0, "lane index out of range");
        *self += value;
    }

    #[inline]
    fn packed_ext_powers(base: Self) -> p3_field::Powers<Self> {
        base.powers()
    }
}

impl HasFrobenius<Poly64> for Poly320 {
    /// Raising to `2^64` fixes the coefficients and sends `y` to `y^16` (`2^64 = 16 mod 31`):
    /// `y -> 1 + y + y^3 + y^4`, `y^2 -> y`, `y^3 -> 1 + y + y^4`, `y^4 -> y^2`.
    #[inline]
    fn frobenius(&self) -> Self {
        let [a0, a1, a2, a3, a4] = self.0;
        Self([a0 + a1 + a3, a1 + a2 + a3, a4, a1, a1 + a3])
    }

    #[inline]
    fn repeated_frobenius(&self, count: usize) -> Self {
        (0..count % DEGREE).fold(*self, |x, _| x.frobenius())
    }

    #[inline]
    fn pseudo_inv(&self) -> Self {
        self.try_inverse().unwrap_or(Self::ZERO)
    }
}

#[cfg(test)]
mod tests {
    use p3_field::extension::HasFrobenius;
    use p3_field::{Field, PrimeCharacteristicRing};
    use rand::rngs::SmallRng;
    use rand::{RngExt, SeedableRng};

    use super::Poly320;
    use crate::Poly64;

    #[test]
    fn field_laws_on_random_elements() {
        let mut rng = SmallRng::seed_from_u64(1);
        let y = Poly320::new([
            Poly64::ZERO,
            Poly64::ONE,
            Poly64::ZERO,
            Poly64::ZERO,
            Poly64::ZERO,
        ]);
        // The modulus: y^5 = y^2 + 1.
        assert_eq!(y.exp_u64(5), y.square() + Poly320::ONE);
        for _ in 0..200 {
            let (a, b, c): (Poly320, Poly320, Poly320) = (rng.random(), rng.random(), rng.random());
            assert_eq!(a * b, b * a);
            assert_eq!((a * b) * c, a * (b * c));
            assert_eq!(a * (b + c), a * b + a * c);
            assert_eq!(a.square(), a * a);
            assert_eq!(a * a.inverse(), Poly320::ONE);
            assert_eq!(a.try_sqrt().unwrap().square(), a);
            assert_eq!(a.frobenius(), (0..64).fold(a, |x, _| x.square()));
            let k: Poly64 = rng.random();
            assert_eq!(a * k, a * Poly320::from(k));
            assert_eq!(Poly320::dot_product::<2>(&[a, b], &[b, c]), a * b + b * c);
        }
    }
}
