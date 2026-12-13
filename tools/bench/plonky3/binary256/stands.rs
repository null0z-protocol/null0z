//! The point an index stands for: where in the next round's polynomial a row the opening showed says
//! something (the coin's `docs/recursion.md`, "The opening").
//!
//! The verifier takes the index to an element of the round's domain, the sum of a basis element for each
//! bit set, and that element down the domain's subspace polynomials, a coordinate each:
//!
//! ```text
//!     x[n-1] = the sum of basis(bit) over the index's bits
//!     x[j-1] = x[j]^2 + x[j]
//! ```
//!
//! Both steps are linear over GF(2) in the index's bits, so every bit of every coordinate is a sum of index
//! bits fixed beforehand: a kind of no gates. The index's bits come in a word each, as the draws give them.

use alloc::vec;
use alloc::vec::Vec;

use p3_binary_dft::domain_point;
use p3_binary_field::Poly64;
use p3_field::PrimeCharacteristicRing;

use crate::circuit::{Builder, Circuit, Wire};

/// The coordinates of the point `index` stands for in a polynomial of `variables` variables, the first first.
///
/// # Panics
///
/// The index is not a word's.
#[must_use]
pub fn point(index: usize, variables: usize) -> Vec<u64> {
    let mut value: Poly64 = domain_point(index);
    let mut coordinates: Vec<u64> = (0..variables)
        .map(|_| {
            let coordinate = value.to_bits();
            value = value.square() + value;
            coordinate
        })
        .collect();
    coordinates.reverse();
    coordinates
}

/// The circuit of the point an index of `bits` bits stands for among `variables` variables: the bits in, a
/// word each, and the coordinates out.
#[must_use]
pub fn circuit(bits: usize, variables: usize) -> Circuit {
    let mut c = Builder::new(&vec![1; bits], &vec![64; variables]);
    // Each bit's own point: the sum of those of the bits set is the index's.
    let of: Vec<Vec<u64>> = (0..bits).map(|bit| point(1 << bit, variables)).collect();
    for coordinate in 0..variables {
        for at in 0..64 {
            let set = (0..bits).filter(|&bit| of[bit][coordinate] >> at & 1 == 1);
            let wire = set.fold(Wire::ZERO, |sum, bit| {
                let wire = c.input(bit)[0];
                c.xor(sum, wire)
            });
            c.output(coordinate, at, wire);
        }
    }
    c.finish()
}
