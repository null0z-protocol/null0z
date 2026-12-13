//! One multiplication in `GF(2^320)`, the challenge field: what a verifier circuit pays per field product.
//!
//! Karatsuba all the way down: 17 coordinate products of 729 bit products each. Every reduction is linear, so free.

use alloc::vec;
use alloc::vec::Vec;

use super::Gadget;
use crate::circuit::{Builder, Circuit, Wire};

/// Two elements of `GF(2^320)`, five 64-bit coordinates each in the basis `1, y, .., y^4`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Mul320(pub [u64; 5], pub [u64; 5]);

impl Gadget for Mul320 {
    const INPUT_WORDS: usize = 10;

    type Output = [u64; 5];

    fn circuit() -> Circuit {
        let mut c = Builder::new(&[320, 320], &[320]);
        let coordinates = |port: usize| -> Vec<Vec<Wire>> {
            c.input(port).chunks(64).map(<[Wire]>::to_vec).collect()
        };
        let (a, b) = (coordinates(0), coordinates(1));

        // The unreduced product in y, each coordinate an unreduced 127-bit product in x.
        let bits = |c: &mut Builder, x: &Vec<Wire>, y: &Vec<Wire>| {
            karatsuba(
                c,
                x,
                y,
                &Wire::ZERO,
                &xor,
                &xor,
                &|c: &mut Builder, &x: &Wire, &y: &Wire| c.and(x, y),
            )
        };
        let mut p = karatsuba(
            &mut c,
            &a,
            &b,
            &vec![Wire::ZERO; 127],
            &xor_all,
            &xor_all,
            &bits,
        );

        // y^5 = y^2 + 1, so y^6 = y^3 + y, y^7 = y^4 + y^2, y^8 = y^3 + y^2 + 1.
        for (high, lows) in [
            (5, &[0, 2][..]),
            (6, &[1, 3]),
            (7, &[2, 4]),
            (8, &[0, 2, 3]),
        ] {
            for &low in lows {
                p[low] = xor_all(&mut c, &p[low], &p[high]);
            }
        }

        // x^64 = x^4 + x^3 + x + 1, from the top bit down.
        for (i, coordinate) in p[..5].iter_mut().enumerate() {
            for bit in (64..127).rev() {
                for low in [0, 1, 3, 4] {
                    coordinate[bit - 64 + low] = c.xor(coordinate[bit - 64 + low], coordinate[bit]);
                }
            }
            for (bit, &wire) in coordinate[..64].iter().enumerate() {
                c.output(0, 64 * i + bit, wire);
            }
        }
        c.finish()
    }

    fn write_input(&self, words: &mut [u64]) {
        words[..5].copy_from_slice(&self.0);
        words[5..].copy_from_slice(&self.1);
    }

    fn decode_output(words: &[u64]) -> [u64; 5] {
        core::array::from_fn(|i| words[i])
    }

    fn write_output(output: &[u64; 5], words: &mut [u64]) {
        words.copy_from_slice(output);
    }
}

pub(crate) fn xor(c: &mut Builder, x: &Wire, y: &Wire) -> Wire {
    c.xor(*x, *y)
}

fn xor_all(c: &mut Builder, x: &Vec<Wire>, y: &Vec<Wire>) -> Vec<Wire> {
    x.iter().zip(y).map(|(&x, &y)| c.xor(x, y)).collect()
}

/// The unreduced product of two polynomials of `n` coefficients each: `2n - 1` coefficients, three half-size
/// products per level instead of four.
pub(crate) fn karatsuba<T: Clone, P: Clone>(
    c: &mut Builder,
    x: &[T],
    y: &[T],
    zero: &P,
    add: &impl Fn(&mut Builder, &T, &T) -> T,
    add_product: &impl Fn(&mut Builder, &P, &P) -> P,
    mul: &impl Fn(&mut Builder, &T, &T) -> P,
) -> Vec<P> {
    let n = x.len();
    if n == 1 {
        return vec![mul(c, &x[0], &y[0])];
    }
    let h = n / 2;
    // Low half plus high half; the high half is the longer one when n is odd.
    let fold = |c: &mut Builder, v: &[T]| -> Vec<T> {
        v[h..]
            .iter()
            .enumerate()
            .map(|(i, t)| if i < h { add(c, &v[i], t) } else { t.clone() })
            .collect()
    };
    let (xs, ys) = (fold(c, x), fold(c, y));
    let low = karatsuba(c, &x[..h], &y[..h], zero, add, add_product, mul);
    let high = karatsuba(c, &x[h..], &y[h..], zero, add, add_product, mul);
    let middle = karatsuba(c, &xs, &ys, zero, add, add_product, mul);

    // low + (middle + low + high) t^h + high t^2h.
    let mut out = vec![zero.clone(); 2 * n - 1];
    for (terms, shifts) in [(&low, &[0, h][..]), (&middle, &[h]), (&high, &[h, 2 * h])] {
        for (i, term) in terms.iter().enumerate() {
            for &shift in shifts {
                out[i + shift] = add_product(c, &out[i + shift], term);
            }
        }
    }
    out
}
