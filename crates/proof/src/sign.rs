//! ML-DSA-87 verification written out step by step (FIPS 204, Algorithms 3 and 8; spec: "Transaction and spend
//! circuit", statement 4), as the spend circuit is to constrain it: Keccak permutations for the hashes, arithmetic
//! mod 8,380,417 for the rest. Not constraints yet. It is tested against the library that signs, so the circuit's
//! table can be filled from it and checked against it.

use hash::Digest;
use p3_keccak::KeccakF;
use p3_symmetric::Permutation;
use std::array::from_fn;

/// The modulus.
const Q: i64 = 8_380_417;
/// Coefficients of a polynomial.
const N: usize = 256;
/// Rows of the key's matrix.
const K: usize = 8;
/// Its columns.
const L: usize = 7;
/// Bits dropped from the key's `t`.
const D: u32 = 13;
/// Coefficients of the challenge that are not 0.
const TAU: usize = 60;
/// The range of the signature's `z`.
const GAMMA1: i64 = 1 << 19;
/// How far inside that range a signature must stay.
const BETA: i64 = 120;
/// Half the step the commitment is rounded by.
const GAMMA2: i64 = (Q - 1) / 32;
/// The most hints a signature carries.
const OMEGA: usize = 75;
/// A 512th root of 1 mod `Q`.
const ZETA: i64 = 1_753;
/// 1/256 mod `Q`.
const HALVED: i64 = 8_347_681;
/// Bytes a permutation takes in or gives out in SHAKE128.
const WIDE: usize = 168;
/// And in SHAKE256.
const RATE: usize = 136;
/// Bytes of a packed polynomial of `z`.
const Z: usize = N * 20 / 8;

type Poly = [i64; N];

/// Whether `signature` is `key`'s over `id` under `context`: what `keys::verify` says, by our own steps.
#[must_use]
pub fn signed(key: &[u8; crate::KEY], context: &[u8], id: &Digest, signature: &[u8; keys::T_SIGNATURE]) -> bool {
    let ((rho, t1), (c_tilde, rest), zetas) = (key.split_at(32), signature.split_at(64), zetas());
    let (z, hint) = rest.split_at(L * Z);
    let (Some(hint), Ok(length)) = (hints(hint), u8::try_from(context.len())) else { return false };
    let z: Vec<i64> = unpack(z, 20).map(|packed| GAMMA1 - packed).collect();
    let within = z.iter().all(|z| z.abs() < GAMMA1 - BETA);
    let forward = |values: &[i64]| -> Poly {
        let mut poly = from_fn(|i| values[i].rem_euclid(Q));
        ntt(&mut poly, &zetas);
        poly
    };
    let z: Vec<Poly> = z.chunks(N).map(forward).collect();
    let t1: Vec<Poly> = unpack(t1, 10).map(|t| t << D).collect::<Vec<_>>().chunks(N).map(forward).collect();
    let c = forward(&challenge(c_tilde));
    let mut w1 = Vec::new();
    for (row, (t1, hint)) in (0u8..).zip(t1.iter().zip(&hint)) {
        let mut w = from_fn(|i| (Q - 1) * c[i] % Q * t1[i] % Q);
        for (column, z) in (0u8..).zip(&z) {
            let mut bytes = shake(WIDE, &[rho, &[column, row]].concat());
            let a = std::iter::repeat_with(|| {
                let [low, mid, high] = from_fn(|_| bytes.next().unwrap_or(0));
                i64::from(u32::from_le_bytes([low, mid, high & 127, 0]))
            });
            for ((w, a), z) in w.iter_mut().zip(a.filter(|a| *a < Q)).zip(z) {
                *w = (*w + a * z) % Q;
            }
        }
        inverse(&mut w, &zetas);
        let high: Vec<u8> = w.iter().zip(hint).map(|(w, hint)| use_hint(*w, *hint)).collect();
        w1.extend(high.chunks(2).map(|pair| pair[0] | pair[1] << 4));
    }
    let tr: Vec<u8> = shake(RATE, key).take(64).collect();
    let mu: Vec<u8> = shake(RATE, &[&tr[..], &[0, length], context, id].concat()).take(64).collect();
    within && shake(RATE, &[mu, w1].concat()).take(64).eq(c_tilde.iter().copied())
}

/// SHAKE: `input` taken in `rate` bytes a permutation, then given out for as long as it is read.
fn shake(rate: usize, input: &[u8]) -> impl Iterator<Item = u8> + use<> {
    let (mut state, mut padded) = ([0u64; 25], [input, &[0x1f]].concat());
    padded.resize(padded.len().next_multiple_of(rate), 0);
    if let Some(last) = padded.last_mut() {
        *last ^= 0x80;
    }
    for block in padded.chunks(rate) {
        for (i, byte) in block.iter().enumerate() {
            state[i / 8] ^= u64::from(*byte) << (8 * (i % 8));
        }
        KeccakF.permute_mut(&mut state);
    }
    std::iter::repeat_with(move || {
        let out: Vec<u8> = state.iter().flat_map(|word| word.to_le_bytes()).take(rate).collect();
        KeccakF.permute_mut(&mut state);
        out
    })
    .flatten()
}

/// The numbers packed in `bytes` at `bits` each, lowest bit first.
fn unpack(bytes: &[u8], bits: usize) -> impl Iterator<Item = i64> {
    let bit = |i: usize| i64::from(bytes[i / 8] >> (i % 8) & 1);
    (0..bytes.len() * 8 / bits).map(move |i| (0..bits).map(|b| bit(i * bits + b) << b).sum())
}

/// The powers of `ZETA` in the order the transform uses them.
fn zetas() -> [i64; N] {
    from_fn(|k| (0..k.reverse_bits() >> (usize::BITS - 8)).fold(1, |power, _| power * ZETA % Q))
}

/// The number-theoretic transform of `w`, in place (Algorithm 41).
fn ntt(w: &mut Poly, zetas: &[i64; N]) {
    let (mut m, mut len) = (0, N / 2);
    while len >= 1 {
        for start in (0..N).step_by(2 * len) {
            m += 1;
            for j in start..start + len {
                let t = zetas[m] * w[j + len] % Q;
                (w[j], w[j + len]) = ((w[j] + t) % Q, (w[j] + Q - t) % Q);
            }
        }
        len /= 2;
    }
}

/// The transform back, in place (Algorithm 42).
fn inverse(w: &mut Poly, zetas: &[i64; N]) {
    let (mut m, mut len) = (N, 1);
    while len < N {
        for start in (0..N).step_by(2 * len) {
            m -= 1;
            for j in start..start + len {
                let t = w[j];
                (w[j], w[j + len]) = ((t + w[j + len]) % Q, (t + Q - w[j + len]) * (Q - zetas[m]) % Q);
            }
        }
        len *= 2;
    }
    for w in w {
        *w = *w * HALVED % Q;
    }
}

/// The challenge polynomial of `c_tilde`: `TAU` coefficients of 1 or -1 (Algorithm 29).
fn challenge(c_tilde: &[u8]) -> Poly {
    let mut bytes = shake(RATE, c_tilde);
    let signs = u64::from_le_bytes(from_fn(|_| bytes.next().unwrap_or(0)));
    let mut c = [0; N];
    for i in N - TAU..N {
        let j = bytes.by_ref().map(usize::from).find(|j| *j <= i).unwrap_or(0);
        (c[i], c[j]) = (c[j], 1 - 2 * (signs >> (i + TAU - N) & 1).cast_signed());
    }
    c
}

/// The hints of a signature, or `None` unless they are packed the one way allowed (Algorithm 21).
fn hints(packed: &[u8]) -> Option<[[bool; N]; K]> {
    let (places, ends) = packed.split_at(OMEGA);
    let (mut hint, mut from) = ([[false; N]; K], 0);
    for (hint, end) in hint.iter_mut().zip(ends) {
        let row = places.get(from..usize::from(*end))?;
        if !row.is_sorted_by(|a, b| a < b) {
            return None;
        }
        for place in row {
            hint[usize::from(*place)] = true;
        }
        from = usize::from(*end);
    }
    places[from..].iter().all(|place| *place == 0).then_some(hint)
}

/// The high bits of `r`, moved one step by a hint (Algorithms 36 and 40).
fn use_hint(r: i64, hint: bool) -> u8 {
    let low = (r + GAMMA2 - 1) % (2 * GAMMA2) - (GAMMA2 - 1);
    let (high, low) = if r - low == Q - 1 { (0, low - 1) } else { ((r - low) / (2 * GAMMA2), low) };
    let moved = if !hint {
        high
    } else if low > 0 {
        high + 1
    } else {
        high + 15
    };
    u8::try_from(moved % 16).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn our_steps_agree_with_the_library_that_signs() {
        for seed in [[1; 32], [2; 32], [3; 32]] {
            let (keys, id) = (keys::spend(&seed), [seed[0]; 64]);
            let (key, mut signature) = (keys::public(&keys).0, keys::sign(&keys, &id, seed));
            assert!(keys::verify(&key, &id, &signature) && signed(&key, keys::CONTEXT, &id, &signature));
            assert!(!signed(&key, b"coin-transparent", &id, &signature), "another context");
            assert!(!signed(&key, keys::CONTEXT, &[9; 64], &signature), "another transaction");
            assert!(!signed(&keys::public(&keys::spend(&[4; 32])).0, keys::CONTEXT, &id, &signature), "another key");
            for at in (0..signature.len()).step_by(41) {
                signature[at] ^= 1 << (at % 8);
                assert_eq!(signed(&key, keys::CONTEXT, &id, &signature), keys::verify(&key, &id, &signature), "{at}");
                signature[at] ^= 1 << (at % 8);
            }
        }
    }
}
