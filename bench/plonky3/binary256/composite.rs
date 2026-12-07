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
    /// The composite has no ports: its words are named through [`Part::word`] and bound by a wiring.
    ///
    /// # Panics
    ///
    /// - There is no kind, a kind is itself a composite, or the kinds are not in order of size, largest first.
    #[must_use]
    pub fn composite(kinds: Vec<(Self, usize)>) -> Self {
        let mut parts = Vec::with_capacity(kinds.len());
        let mut offset = 0usize;
        for (kind, log_copies) in kinds {
            assert!(kind.parts.is_empty(), "a kind is a plain circuit");
            let bits = 1usize << (kind.k_log + log_copies);
            assert_eq!(offset % bits, 0, "kinds in order of size, largest first");
            parts.push(Part {
                kind,
                log_copies,
                offset,
            });
            offset += bits;
        }
        let const_pos = parts.first().expect("at least one kind").kind.const_pos;

        // Gate 0 is the shared constant; each copy's gates follow with their slots and wires moved.
        let mut gates = vec![Gate::Free(slot(const_pos))];
        for part in &parts {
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
        let mut circuit = Self {
            gates,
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
    pub(crate) fn local_form<V: Field>(&self, u: &[V], w: &[V], alpha: V) -> (V, V) {
        assert_eq!(u.len(), 1 << self.k_log, "one weight per row");
        assert_eq!(w.len(), u.len(), "one entry per slot");
        let (mut own, mut reads_a, mut reads_b) = (V::ZERO, V::ZERO, V::ZERO);

        // Each wire carries its combination of the copy's columns, and whether the constant is in it.
        let mut wires: Vec<(V, bool)> = Vec::with_capacity(self.gates.len());
        for &gate in &self.gates {
            let wire = match gate {
                Gate::Free(s) if s as usize == self.const_pos => (V::ZERO, true),
                Gate::Free(s) => {
                    let s = s as usize;
                    own += u[s] * w[s];
                    reads_b += u[s];
                    (w[s], false)
                }
                Gate::Xor(x, y) => {
                    let (x, y) = (wires[x as usize], wires[y as usize]);
                    (x.0 + y.0, x.1 ^ y.1)
                }
                Gate::And(x, y, s) => {
                    let (x, y, s) = (wires[x as usize], wires[y as usize], s as usize);
                    own += u[s] * (x.0 + alpha * y.0);
                    if x.1 {
                        reads_a += u[s];
                    }
                    if y.1 {
                        reads_b += u[s];
                    }
                    (w[s], false)
                }
                Gate::Copy(x, s) => {
                    let (x, s) = (wires[x as usize], s as usize);
                    own += u[s] * x.0;
                    if x.1 {
                        reads_a += u[s];
                    }
                    reads_b += u[s];
                    (w[s], false)
                }
            };
            wires.push(wire);
        }
        (own, reads_a + alpha * reads_b)
    }
}
