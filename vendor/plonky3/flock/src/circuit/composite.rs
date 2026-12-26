//! Composite circuits: copies of several kinds of small circuit in one instance, sharing one constant.
//!
//! The verifier walks each kind's gate list once, however many copies an instance holds.

use alloc::vec;
use alloc::vec::Vec;

use p3_field::Field;

use super::{Circuit, Gate, slot};

/// One kind of circuit in a composite: `2^log_copies` copies side by side from an aligned offset.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Part {
    /// The circuit every copy runs.
    kind: Circuit,
    /// Copies, as a power of two.
    log_copies: usize,
    /// Slot of the first copy's first bit.
    offset: usize,
}

impl Part {
    /// The circuit every copy runs.
    #[must_use]
    pub const fn kind(&self) -> &Circuit {
        &self.kind
    }

    /// Copies, as a power of two.
    #[must_use]
    pub const fn log_copies(&self) -> usize {
        self.log_copies
    }

    /// Word of the first copy's first bit.
    #[must_use]
    pub const fn first_word(&self) -> usize {
        self.offset / 64
    }

    /// The copies from `copy` on as a part of their own, for what is laid out in runs of copies.
    #[must_use]
    pub fn from(&self, copy: usize) -> Self {
        Self {
            offset: self.offset + (copy << self.kind.k_log),
            ..self.clone()
        }
    }

    /// A word of one copy, as a word of the composite.
    #[must_use]
    pub const fn word(&self, copy: usize, word: usize) -> usize {
        (self.offset + (copy << self.kind.k_log)) / 64 + word
    }
}

impl Circuit {
    /// One circuit of `2^log_copies` copies of each kind, the kinds side by side.
    ///
    /// The copies keep their slots but share the first copy's constant; their own constant slots stay zero.
    /// Only the kinds are kept: an instance's gates are theirs, copy after copy ([`Self::flat`]).
    /// The composite has no ports: its words are named through [`Part::word`] and bound by a wiring.
    ///
    /// # Panics
    ///
    /// - There is no kind, a kind is itself a composite, or the kinds are not in order of size, largest first.
    #[must_use]
    pub fn composite(kinds: Vec<(Self, usize)>) -> Self {
        let circuit = Self::spaced(kinds);
        let bits = |part: &Part| 1usize << (part.kind.k_log + part.log_copies);
        let bits: usize = circuit.parts.iter().map(bits).sum();
        assert_eq!(
            circuit.useful_bits, bits,
            "kinds in order of size, largest first"
        );
        circuit
    }

    /// [`Self::composite`] of kinds in another order, as that of their sizes in a hidden proof: each stands at the
    /// first multiple of its own size, and what is left before it is zeros.
    ///
    /// # Panics
    ///
    /// There is no kind, or a kind is itself a composite.
    #[must_use]
    pub fn spaced(kinds: Vec<(Self, usize)>) -> Self {
        let mut parts = Vec::with_capacity(kinds.len());
        let mut offset = 0usize;
        for (kind, log_copies) in kinds {
            assert!(kind.parts.is_empty(), "a kind is a plain circuit");
            let bits = 1usize << (kind.k_log + log_copies);
            offset = offset.next_multiple_of(bits);
            parts.push(Part {
                kind,
                log_copies,
                offset,
            });
            offset += bits;
        }
        let const_pos = parts.first().expect("at least one kind").kind.const_pos;

        let mut circuit = Self {
            gates: Vec::new(),
            const_pos,
            k_log: offset.next_power_of_two().trailing_zeros() as usize,
            useful_bits: offset,
            n_input_words: 0,
            inputs: Vec::new(),
            outputs: Vec::new(),
            parts,
            digest: [0; 64],
        };
        circuit.digest = circuit.compute_digest();
        circuit
    }

    /// A composite's gates written out: the shared constant, then each copy's with their slots and wires moved.
    /// As large as the instance, where the kinds are not: made only for a walk of the whole instance, which
    /// neither the prover nor the verifier takes.
    pub(crate) fn flat(&self) -> Vec<Gate> {
        // Gate 0 is the shared constant; each copy's gates follow with their slots and wires moved.
        let mut gates = vec![Gate::Free(slot(self.const_pos))];
        for part in &self.parts {
            let kind = &part.kind;
            for copy in 0..1usize << part.log_copies {
                let base = slot(part.offset + (copy << kind.k_log));
                let mut wires: Vec<u32> = Vec::with_capacity(kind.gates.len());
                for &gate in &kind.gates {
                    let moved = match gate {
                        Gate::Free(s) if s as usize == kind.const_pos => {
                            wires.push(0);
                            continue;
                        }
                        Gate::Free(s) => Gate::Free(base + s),
                        Gate::Xor(x, y) => Gate::Xor(wires[x as usize], wires[y as usize]),
                        Gate::And(x, y, s) => {
                            Gate::And(wires[x as usize], wires[y as usize], base + s)
                        }
                        Gate::Copy(x, s) => Gate::Copy(wires[x as usize], base + s),
                    };
                    wires.push(slot(gates.len()));
                    gates.push(moved);
                }
            }
        }
        gates
    }

    /// The kinds of a composite, in slot order; none for a circuit built from gates.
    #[must_use]
    pub fn parts(&self) -> &[Part] {
        &self.parts
    }

    /// The form `u^T (A_0 + alpha B_0) w` of one copy, in the two pieces a composite weighs apart.
    ///
    /// The first reads the copy's own columns of `w`; the second is the weight of the rows that read the
    /// constant, whose column the copies share. The constant's own row is in neither.
    ///
    /// # Panics
    ///
    /// - A vector has the wrong length.
    pub(crate) fn local_form<V: Field>(&self, u: [&[V]; 2], w: [&[V]; 2], alpha: V) -> (V, V) {
        let words = 1 << (self.k_log - 6);
        assert_eq!(
            (u[0].len(), u[1].len()),
            (words, 64),
            "a weight a word, and one a bit of a word"
        );
        assert_eq!(
            (w[0].len(), w[1].len()),
            (words, 64),
            "an entry a word, and one a bit of a word"
        );
        // Row `64 i + v` weighs `u[0][i] u[1][v]` and column `64 i + v` is `w[0][i] w[1][v]`. So a word's
        // rows are summed by the second weight and the word taken by the first once, and a free row, which
        // is its own column by its weight, is a sum with no product at all: what is left is a product a
        // gate that reads a wire, where tables of the weights and the columns are two a slot.
        let pairs: Vec<V> = u[1].iter().zip(w[1]).map(|(&u, &w)| u * w).collect();
        let (mut own, mut free) = (V::zero_vec(words), V::zero_vec(words));
        let (mut reads_a, mut reads_b) = (V::zero_vec(words), V::zero_vec(words));

        // Each wire carries its combination of the copy's columns, and whether the constant is in it; a
        // wire that is a slot is that column, worked out when first read.
        const KNOWN: u32 = u32::MAX;
        let mut wires: Vec<(V, bool, u32)> = Vec::with_capacity(self.gates.len());
        let read = |wires: &mut Vec<(V, bool, u32)>, at: u32| -> (V, bool) {
            let wire = &mut wires[at as usize];
            if wire.2 != KNOWN {
                let s = wire.2 as usize;
                (wire.0, wire.2) = (w[0][s / 64] * w[1][s % 64], KNOWN);
            }
            (wire.0, wire.1)
        };
        for &gate in &self.gates {
            let wire = match gate {
                Gate::Free(s) if s as usize == self.const_pos => (V::ZERO, true, KNOWN),
                Gate::Free(s) => {
                    free[s as usize / 64] += pairs[s as usize % 64];
                    reads_b[s as usize / 64] += u[1][s as usize % 64];
                    (V::ZERO, false, s)
                }
                Gate::Xor(x, y) => {
                    let (x, y) = (read(&mut wires, x), read(&mut wires, y));
                    (x.0 + y.0, x.1 ^ y.1, KNOWN)
                }
                Gate::And(x, y, s) => {
                    let (x, y, at) = (read(&mut wires, x), read(&mut wires, y), s as usize);
                    own[at / 64] += u[1][at % 64] * (x.0 + alpha * y.0);
                    if x.1 {
                        reads_a[at / 64] += u[1][at % 64];
                    }
                    if y.1 {
                        reads_b[at / 64] += u[1][at % 64];
                    }
                    (V::ZERO, false, s)
                }
                Gate::Copy(x, s) => {
                    let (x, at) = (read(&mut wires, x), s as usize);
                    own[at / 64] += u[1][at % 64] * x.0;
                    if x.1 {
                        reads_a[at / 64] += u[1][at % 64];
                    }
                    reads_b[at / 64] += u[1][at % 64];
                    (V::ZERO, false, s)
                }
            };
            wires.push(wire);
        }
        // A word with nothing in it is left out.
        let by_word = |sums: &[V], by: &dyn Fn(usize) -> V| -> V {
            (0..words)
                .filter(|&word| sums[word] != V::ZERO)
                .map(|word| sums[word] * by(word))
                .sum()
        };
        let own =
            by_word(&own, &|word| u[0][word]) + by_word(&free, &|word| u[0][word] * w[0][word]);
        (
            own,
            by_word(&reads_a, &|word| u[0][word]) + alpha * by_word(&reads_b, &|word| u[0][word]),
        )
    }
}
